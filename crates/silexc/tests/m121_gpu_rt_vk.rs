#![forbid(unsafe_code)]
#![cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn run(c: &mut Command) {
    let o = c.output().unwrap();
    assert!(o.status.success(), "{c:?}: {o:?}");
}

#[test]
fn vulkan_abi_v2() {
    let d = wasi::temp();
    let dir = d.0.canonicalize().unwrap();
    let runtime = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../runtime");
    let cc = || {
        let mut c = Command::new("cc");
        c.current_dir(&dir)
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-I"])
            .arg(&runtime);
        c
    };
    let source = runtime.join("silex_gpu_rt_vk.c");
    run(cc().arg("-fsyntax-only").arg(&source));
    // Use the compiler's include path so SDK installations outside /usr work too.
    let header = cc()
        .args(["-E", "-x", "c", "-include", "vulkan/vulkan.h", "-"])
        .output()
        .unwrap();
    if header.status.success() {
        fs::write(dir.join("abi.c"), SDK_CHECK).unwrap();
        run(cc().args(["-fsyntax-only", "abi.c"]));
    } else {
        assert_ne!(
            std::env::var("SILEX_REQUIRE_SPIRV_TOOLS").as_deref(),
            Ok("1"),
            "required <vulkan/vulkan.h> unavailable: {}",
            String::from_utf8_lossy(&header.stderr)
        );
        eprintln!("skipping SDK conformance check because <vulkan/vulkan.h> is unavailable");
    }
    let shared = if cfg!(target_os = "macos") {
        "-dynamiclib"
    } else {
        "-shared"
    };
    fs::write(
        dir.join("reject.c"),
        r#"
#include "silex_gpu_rt_vk.c"
#include <assert.h>
int main(void) {
 if(SILEX_VULKAN_LOADER_PATH[0]!='/') {
 assert(silex_gpu_rt_init(2)==SILEX_GPU_ERR_INVALID_ARG);
 } else {
 assert(!silex_gpu_rt_init(2));
 silex_gpu_session_t s;
 assert(silex_gpu_session_open(0,0,0,&s)==SILEX_GPU_ERR_UNSUPPORTED);
 }
}
"#,
    )
    .unwrap();
    fs::write(dir.join("missing.c"), "void vkCreateInstance(void) {}").unwrap();
    run(cc().args([shared, "-fPIC", "missing.c", "-o", "missing.so"]));
    for path in [
        None,
        Some(String::new()),
        Some("relative.so".into()),
        Some(dir.join("missing.so").display().to_string()),
    ] {
        let mut cmd = cc();
        if let Some(path) = path {
            cmd.arg(format!(r#"-DSILEX_VULKAN_LOADER_PATH="{path}""#));
        }
        run(cmd.args(["reject.c", "-ldl", "-o", "reject"]));
        run(Command::new(dir.join("reject")).current_dir(&dir));
    }
    let declarations = fs::read_to_string(source).unwrap();
    let (abi, _) = declarations.split_once("/* Runtime state */").unwrap();
    fs::write(dir.join("mock.c"), format!("{abi}\n{MOCK}")).unwrap();
    let lib = dir.join("libvulkan.so");
    run(cc().args([shared, "-fPIC", "mock.c", "-o"]).arg(&lib));
    fs::write(dir.join("check.c"), HARNESS).unwrap();
    run(cc()
        .arg(format!(r#"-DSILEX_VULKAN_LOADER_PATH="{}""#, lib.display()))
        .arg("check.c")
        .arg(&lib)
        .args(["-ldl", "-o", "check"]));
    let check = |case: &str| run(Command::new(dir.join("check")).current_dir(&dir).arg(case));
    for case in [
        "normal",
        "limits",
        "wait",
        "submit",
        "poolfail",
        "launch",
        "stagewipe",
        "closewipe",
        "shutdownwipe",
    ] {
        check(case);
    }
    d.grant(r#""Gpu","Unsafe""#);
    d.source("kernel fn k(let x:Slice[u16]@gpu,copy n:u64,inout y:MutSlice[u32]@gpu){let i=gpu_block_id_x()*gpu_block_dim_x()+gpu_thread_id_x();if i<y.len(){y[i]=(x[i] as u32)^(n as u32);}}");
    fs::create_dir(dir.join("out")).unwrap();
    let mut build = Command::new(env!("CARGO_BIN_EXE_silexc"));
    build.current_dir(&dir).args([
        "build",
        "m.sx",
        "--release",
        "--emit=spv-bin",
        "--no-cache",
        "--out",
        "out",
    ]);
    // Exercise the actual injector even without MLIR tools. The mock validator
    // checks the entire module, including the debug/annotation boundary.
    check("fixture");
    let tools = dir.join("tools");
    fs::create_dir(&tools).unwrap();
    for (name, body) in [
        (
            "mlir-translate",
            r#"/bin/cp "$3" "$DATA/input.mlir"
/bin/cp "$DATA/raw.spv" "$5""#,
        ),
        ("spirv-val", r#"/usr/bin/cmp "$DATA/expected.spv" "$3""#),
    ] {
        let tool = tools.join(name);
        fs::write(&tool, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        fs::set_permissions(tool, fs::Permissions::from_mode(0o755)).unwrap();
    }
    run(build.env("PATH", &tools).env("DATA", &dir));
    let mlir = fs::read_to_string(dir.join("input.mlir")).unwrap();
    for i in 0..5 {
        let binding = format!("@k_arg{i} bind(0, {i})");
        let declaration = mlir.lines().find(|line| line.contains(&binding)).unwrap();
        let member = if i == 3 { "[0]" } else { "[0, NonWritable]" };
        assert!(
            declaration.contains(&format!("stride=8> {member})")),
            "{declaration}"
        );
    }
    check("real");
    for tool in ["mlir-translate", "spirv-val"] {
        if let Err(e) = Command::new(tool).arg("--version").output() {
            assert!(
                e.kind() == std::io::ErrorKind::NotFound
                    && std::env::var("SILEX_REQUIRE_SPIRV_TOOLS").as_deref() != Ok("1"),
                "{tool}: {e}"
            );
            eprintln!("skipping real compiler dispatch because {tool} is missing");
            return;
        }
    }
    run(build.env("PATH", std::env::var_os("PATH").unwrap()));
    check("real");
}
const SDK_CHECK: &str = r#"
#include <vulkan/vulkan.h>
#include "silex_gpu_rt_vk.c"
#define MATCH(local, sdk) _Static_assert((uint32_t)(local) == (uint32_t)(sdk), #sdk)
#define CHECK_ST(name) MATCH(ST_##name, VK_STRUCTURE_TYPE_##name)
CHECK_ST(APPLICATION_INFO);
CHECK_ST(INSTANCE_CREATE_INFO);
CHECK_ST(DEVICE_QUEUE_CREATE_INFO);
CHECK_ST(DEVICE_CREATE_INFO);
CHECK_ST(SUBMIT_INFO);
CHECK_ST(MEMORY_ALLOCATE_INFO);
CHECK_ST(MAPPED_MEMORY_RANGE);
CHECK_ST(BUFFER_CREATE_INFO);
CHECK_ST(SHADER_MODULE_CREATE_INFO);
CHECK_ST(PIPELINE_SHADER_STAGE_CREATE_INFO);
CHECK_ST(COMPUTE_PIPELINE_CREATE_INFO);
CHECK_ST(PIPELINE_LAYOUT_CREATE_INFO);
CHECK_ST(DESCRIPTOR_SET_LAYOUT_CREATE_INFO);
CHECK_ST(DESCRIPTOR_POOL_CREATE_INFO);
CHECK_ST(DESCRIPTOR_SET_ALLOCATE_INFO);
CHECK_ST(WRITE_DESCRIPTOR_SET);
CHECK_ST(COMMAND_POOL_CREATE_INFO);
CHECK_ST(COMMAND_BUFFER_ALLOCATE_INFO);
CHECK_ST(COMMAND_BUFFER_BEGIN_INFO);
CHECK_ST(MEMORY_BARRIER);
CHECK_ST(PHYSICAL_DEVICE_VULKAN_1_2_FEATURES);
CHECK_ST(PHYSICAL_DEVICE_FEATURES_2);
#define CHECK_FLAG(name) MATCH(name, VK_##name)
CHECK_FLAG(BUFFER_USAGE_STORAGE_BUFFER_BIT);
CHECK_FLAG(BUFFER_USAGE_TRANSFER_DST_BIT);
CHECK_FLAG(MEMORY_PROPERTY_HOST_VISIBLE_BIT);
CHECK_FLAG(MEMORY_PROPERTY_HOST_COHERENT_BIT);
CHECK_FLAG(QUEUE_COMPUTE_BIT);
CHECK_FLAG(SHADER_STAGE_COMPUTE_BIT);
CHECK_FLAG(COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT);
CHECK_FLAG(PIPELINE_BIND_POINT_COMPUTE);
MATCH(API12, VK_API_VERSION_1_2);
MATCH(STORAGE, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER);
MATCH(COMPUTE, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT);
MATCH(HOST, VK_PIPELINE_STAGE_HOST_BIT);
MATCH(TRANSFER, VK_PIPELINE_STAGE_TRANSFER_BIT);
MATCH(SHADER_READ, VK_ACCESS_SHADER_READ_BIT);
MATCH(SHADER_WRITE, VK_ACCESS_SHADER_WRITE_BIT);
MATCH(HOST_READ, VK_ACCESS_HOST_READ_BIT);
MATCH(HOST_WRITE, VK_ACCESS_HOST_WRITE_BIT);
MATCH(TRANSFER_WRITE, VK_ACCESS_TRANSFER_WRITE_BIT);
"#;

const MOCK: &str = r#"
#define API12 ((1u<<22)|(2u<<12))
#include <assert.h>
#define HANDLE ((void *)&phase)
struct VkDeviceMemory_T {
    size_t size;
    unsigned char data[1024];
};
struct VkBuffer_T {
    size_t size;
    VkDeviceMemory memory;
};
const void *original;
const char *mode = "";
static struct VkInstance_T { unsigned destroys; } instances[32];
static struct VkDevice_T {
    unsigned destroys, buffers, frees, unmaps, shaders, command_pools, other;
} devices[32];
static unsigned instance_count, device_count;
void check_cleanup(VkInstance instance, VkDevice device, unsigned clean) {
    assert(instance->destroys == clean && device->destroys == clean);
    assert(device->buffers == 2 * clean && device->frees == 2 * clean);
    assert(device->unmaps == 2 * clean && device->command_pools == 2 * clean);
    assert(device->shaders == clean && !device->other);
}
unsigned flushes, invalidates, dispatches, fills, pools, phase;
static bool is(const char *s) { return !strcmp(mode, s); }
VkResult vkCreateInstance(const VkInstanceCreateInfo *pCreateInfo,
                          const VkAllocationCallbacks *pAllocator, VkInstance *pInstance) {
    (void)pAllocator;
    assert(pCreateInfo->pApplicationInfo->apiVersion == API12);
    assert(instance_count < sizeof instances / sizeof *instances);
    *pInstance = &instances[instance_count++];
    return 0;
}
void vkDestroyInstance(VkInstance instance, const VkAllocationCallbacks *pAllocator) {
    (void)pAllocator;
    instance->destroys++;
}
VkResult vkEnumeratePhysicalDevices(VkInstance instance, uint32_t *pPhysicalDeviceCount,
                                    VkPhysicalDevice *pPhysicalDevices) {
    (void)instance;
    *pPhysicalDeviceCount = 1;
    if (pPhysicalDevices)
        *pPhysicalDevices = HANDLE;
    return 0;
}
void vkGetPhysicalDeviceProperties(VkPhysicalDevice physicalDevice,
                                   VkPhysicalDeviceProperties *pProperties) {
    (void)physicalDevice;
    pProperties->apiVersion = API12 - is("old");
    pProperties->limits =
        (VkPhysicalDeviceLimits){.maxComputeWorkGroupCount = {4, 1, 1},
                                 .maxComputeWorkGroupSize = {is("size") ? 32 : 128, 1, 1},
                                 .maxComputeWorkGroupInvocations = is("invocations") ? 32 : 128,
                                 .maxComputeSharedMemorySize = 16,
                                 .minStorageBufferOffsetAlignment = 256,
                                 .maxStorageBufferRange = is("round") ? 1023 : 1024,
                                 .maxDescriptorSetStorageBuffers = is("set") ? 4 : 64,
                                 .maxPerStageDescriptorStorageBuffers = is("stage") ? 4 : 64};
}
void vkGetPhysicalDeviceFeatures2(VkPhysicalDevice physicalDevice,
                                  VkPhysicalDeviceFeatures2 *pFeatures) {
    (void)physicalDevice;
    assert(pFeatures->sType == 1000059000);
    VkPhysicalDeviceVulkan12Features *v = pFeatures->pNext;
    assert(v->sType == 51);
    v->shaderInt8 = !is("i8");
    pFeatures->features = (VkPhysicalDeviceFeatures){.shaderInt16 = !is("i16"),
                                                     .shaderInt64 = !is("i64"),
                                                     .shaderFloat64 = !is("f64"),
                                                     .robustBufferAccess = !is("robust")};
}
void vkGetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice physicalDevice,
                                              uint32_t *pQueueFamilyPropertyCount,
                                              VkQueueFamilyProperties *pQueueFamilyProperties) {
    (void)physicalDevice;
    *pQueueFamilyPropertyCount = 2;
    if (pQueueFamilyProperties)
        pQueueFamilyProperties[1] =
            (VkQueueFamilyProperties){.queueFlags = is("queue") ? 1 : 2, .queueCount = 1};
}
void vkGetPhysicalDeviceMemoryProperties(VkPhysicalDevice physicalDevice,
                                         VkPhysicalDeviceMemoryProperties *pMemoryProperties) {
    (void)physicalDevice;
    pMemoryProperties->memoryTypeCount = 1;
    pMemoryProperties->memoryTypes[0].propertyFlags = is("coherent") ? 6 : 2;
}
VkResult vkCreateDevice(VkPhysicalDevice physicalDevice, const VkDeviceCreateInfo *pCreateInfo,
                        const VkAllocationCallbacks *pAllocator, VkDevice *pDevice) {
    (void)physicalDevice;
    (void)pAllocator;
    const VkPhysicalDeviceFeatures *f = pCreateInfo->pEnabledFeatures;
    const VkPhysicalDeviceVulkan12Features *v = pCreateInfo->pNext;
    assert(f->shaderInt16 && f->shaderInt64 && f->shaderFloat64 && f->robustBufferAccess &&
           v->sType == 51 && v->shaderInt8 &&
           pCreateInfo->pQueueCreateInfos->queueFamilyIndex == 1);
    assert(device_count < sizeof devices / sizeof *devices);
    *pDevice = &devices[device_count++];
    return 0;
}
void vkDestroyDevice(VkDevice device, const VkAllocationCallbacks *pAllocator) {
    (void)pAllocator;
    device->destroys++;
}
void vkGetDeviceQueue(VkDevice device, uint32_t queueFamilyIndex, uint32_t queueIndex,
                      VkQueue *pQueue) {
    (void)device;
    (void)queueIndex;
    assert(queueFamilyIndex == 1);
    *pQueue = HANDLE;
}
VkResult vkCreateBuffer(VkDevice device, const VkBufferCreateInfo *pCreateInfo,
                        const VkAllocationCallbacks *pAllocator, VkBuffer *pBuffer) {
    (void)device;
    (void)pAllocator;
    assert(pCreateInfo->size == 1024 || pCreateInfo->size == 8);
    *pBuffer = calloc(1, sizeof(**pBuffer));
    (*pBuffer)->size = pCreateInfo->size;
    return 0;
}
void vkDestroyBuffer(VkDevice device, VkBuffer buffer, const VkAllocationCallbacks *pAllocator) {
    (void)pAllocator;
    device->buffers++;
    free(buffer);
}
void vkGetBufferMemoryRequirements(VkDevice device, VkBuffer buffer,
                                   VkMemoryRequirements *pMemoryRequirements) {
    (void)device;
    *pMemoryRequirements = (VkMemoryRequirements){buffer->size, 8, 1};
}
VkResult vkAllocateMemory(VkDevice device, const VkMemoryAllocateInfo *pAllocateInfo,
                          const VkAllocationCallbacks *pAllocator, VkDeviceMemory *pMemory) {
    (void)device;
    (void)pAllocator;
    *pMemory = malloc(sizeof(**pMemory));
    (*pMemory)->size = pAllocateInfo->allocationSize;
    memset((*pMemory)->data, 0xab, 1024);
    return 0;
}
void vkFreeMemory(VkDevice device, VkDeviceMemory memory, const VkAllocationCallbacks *pAllocator) {
    (void)pAllocator;
    device->frees++;
    for (size_t i = 0; i < memory->size; i++)
        assert(memory->data[i] == 0);
    free(memory);
}
VkResult vkBindBufferMemory(VkDevice device, VkBuffer buffer, VkDeviceMemory memory,
                            VkDeviceSize memoryOffset) {
    (void)device;
    assert(!memoryOffset && buffer->size == memory->size);
    buffer->memory = memory;
    return 0;
}
VkResult vkMapMemory(VkDevice device, VkDeviceMemory memory, VkDeviceSize offset, VkDeviceSize size,
                     VkMemoryMapFlags flags, void **ppData) {
    (void)device;
    (void)offset;
    (void)size;
    (void)flags;
    *ppData = memory->data;
    return 0;
}
void vkUnmapMemory(VkDevice device, VkDeviceMemory memory) {
    (void)memory;
    device->unmaps++;
}
VkResult vkFlushMappedMemoryRanges(VkDevice device, uint32_t memoryRangeCount,
                                   const VkMappedMemoryRange *pMemoryRanges) {
    (void)device;
    assert(memoryRangeCount == 1 && pMemoryRanges->size == UINT64_MAX);
    if (is("stagewipe") && dispatches) return -1;
    flushes++;
    return 0;
}
VkResult vkInvalidateMappedMemoryRanges(VkDevice device, uint32_t memoryRangeCount,
                                        const VkMappedMemoryRange *pMemoryRanges) {
    (void)device;
    assert(memoryRangeCount == 1 && pMemoryRanges->size == UINT64_MAX);
    invalidates++;
    return 0;
}
VkResult vkCreateShaderModule(VkDevice device, const VkShaderModuleCreateInfo *pCreateInfo,
                              const VkAllocationCallbacks *pAllocator,
                              VkShaderModule *pShaderModule) {
    (void)device;
    (void)pAllocator;
    assert((const void *)pCreateInfo->pCode != original &&
           ((uintptr_t)pCreateInfo->pCode % 4) == 0);
    assert(!memcmp(original, pCreateInfo->pCode, pCreateInfo->codeSize));
    *pShaderModule = HANDLE;
    return 0;
}
void vkDestroyShaderModule(VkDevice device, VkShaderModule shaderModule,
                           const VkAllocationCallbacks *pAllocator) {
    (void)shaderModule;
    (void)pAllocator;
    device->shaders++;
}
VkResult vkCreateDescriptorSetLayout(VkDevice device,
                                     const VkDescriptorSetLayoutCreateInfo *pCreateInfo,
                                     const VkAllocationCallbacks *pAllocator,
                                     VkDescriptorSetLayout *pSetLayout) {
    (void)device;
    (void)pAllocator;
    assert(pCreateInfo->bindingCount == 5);
    *pSetLayout = HANDLE;
    return 0;
}
void vkDestroyDescriptorSetLayout(VkDevice device, VkDescriptorSetLayout descriptorSetLayout,
                                  const VkAllocationCallbacks *pAllocator) {
    (void)descriptorSetLayout;
    (void)pAllocator;
    device->other++;
}
VkResult vkCreatePipelineLayout(VkDevice device, const VkPipelineLayoutCreateInfo *pCreateInfo,
                                const VkAllocationCallbacks *pAllocator,
                                VkPipelineLayout *pPipelineLayout) {
    (void)device;
    (void)pAllocator;
    assert(pCreateInfo->setLayoutCount == !is("zero"));
    *pPipelineLayout = HANDLE;
    return 0;
}
void vkDestroyPipelineLayout(VkDevice device, VkPipelineLayout pipelineLayout,
                             const VkAllocationCallbacks *pAllocator) {
    (void)pipelineLayout;
    (void)pAllocator;
    device->other++;
}
VkResult vkCreateComputePipelines(VkDevice device, VkPipelineCache pipelineCache,
                                  uint32_t createInfoCount,
                                  const VkComputePipelineCreateInfo *pCreateInfos,
                                  const VkAllocationCallbacks *pAllocator, VkPipeline *pPipelines) {
    (void)device;
    (void)pipelineCache;
    (void)pAllocator;
    assert(createInfoCount == 1 && pCreateInfos->stage.stage == 32);
    *pPipelines = HANDLE;
    return 0;
}
void vkDestroyPipeline(VkDevice device, VkPipeline pipeline,
                       const VkAllocationCallbacks *pAllocator) {
    (void)pipeline;
    (void)pAllocator;
    device->other++;
}
VkResult vkCreateDescriptorPool(VkDevice device, const VkDescriptorPoolCreateInfo *pCreateInfo,
                                const VkAllocationCallbacks *pAllocator,
                                VkDescriptorPool *pDescriptorPool) {
    (void)device;
    (void)pCreateInfo;
    (void)pAllocator;
    assert(!is("zero"));
    pools++;
    *pDescriptorPool = HANDLE;
    return 0;
}
void vkDestroyDescriptorPool(VkDevice device, VkDescriptorPool descriptorPool,
                             const VkAllocationCallbacks *pAllocator) {
    (void)descriptorPool;
    (void)pAllocator;
    device->other++;
}
VkResult vkAllocateDescriptorSets(VkDevice device, const VkDescriptorSetAllocateInfo *pAllocateInfo,
                                  VkDescriptorSet *pDescriptorSets) {
    (void)device;
    (void)pAllocateInfo;
    assert(!is("zero"));
    *pDescriptorSets = HANDLE;
    return 0;
}
void vkUpdateDescriptorSets(VkDevice device, uint32_t descriptorWriteCount,
                            const VkWriteDescriptorSet *pDescriptorWrites,
                            uint32_t descriptorCopyCount,
                            const VkCopyDescriptorSet *pDescriptorCopies) {
    (void)device;
    (void)descriptorCopyCount;
    (void)pDescriptorCopies;
    assert(!is("zero") && descriptorWriteCount == 5);
    for (unsigned i = 0; i < 5; i++) {
        const VkWriteDescriptorSet *w = pDescriptorWrites + i;
        const VkDescriptorBufferInfo *b = w->pBufferInfo;
        assert(w->dstBinding == i && w->descriptorType == 7 && w->descriptorCount == 1);
        if ((i == 0 && !is("empty")) || i == 3) {
            assert(b->offset == 256 && b->range == 24 && b->buffer->size == 1024);
        } else {
            uint64_t x;
            memcpy(&x, b->buffer->memory->data, 8);
            assert(b->range == 8 && !b->offset && b->buffer->size == 8);
            assert(x == (i == 2 ? 42 : (i < 2 && is("empty") ? 0 : 3)));
        }
    }
}
VkResult vkCreateCommandPool(VkDevice device, const VkCommandPoolCreateInfo *pCreateInfo,
                             const VkAllocationCallbacks *pAllocator, VkCommandPool *pCommandPool) {
    (void)device;
    (void)pCreateInfo;
    (void)pAllocator;
    if (is("poolfail"))
        return -1;
    *pCommandPool = HANDLE;
    return 0;
}
void vkDestroyCommandPool(VkDevice device, VkCommandPool commandPool,
                          const VkAllocationCallbacks *pAllocator) {
    (void)commandPool;
    (void)pAllocator;
    device->command_pools++;
}
VkResult vkAllocateCommandBuffers(VkDevice device, const VkCommandBufferAllocateInfo *pAllocateInfo,
                                  VkCommandBuffer *pCommandBuffers) {
    (void)device;
    (void)pAllocateInfo;
    *pCommandBuffers = HANDLE;
    return 0;
}
VkResult vkBeginCommandBuffer(VkCommandBuffer commandBuffer,
                              const VkCommandBufferBeginInfo *pBeginInfo) {
    (void)commandBuffer;
    (void)pBeginInfo;
    return 0;
}
VkResult vkEndCommandBuffer(VkCommandBuffer commandBuffer) {
    (void)commandBuffer;
    return 0;
}
void vkCmdFillBuffer(VkCommandBuffer commandBuffer, VkBuffer dstBuffer, VkDeviceSize dstOffset,
                     VkDeviceSize size, uint32_t data) {
    (void)commandBuffer;
    assert(!dstOffset && !data && size == 1024 && dstBuffer->size == size);
    fills++;
    memset(dstBuffer->memory->data, 0, size);
    phase = 3;
}
void vkCmdPipelineBarrier(VkCommandBuffer commandBuffer, VkPipelineStageFlags srcStageMask,
                          VkPipelineStageFlags dstStageMask, VkDependencyFlags dependencyFlags,
                          uint32_t memoryBarrierCount, const VkMemoryBarrier *pMemoryBarriers,
                          uint32_t bufferMemoryBarrierCount,
                          const VkBufferMemoryBarrier *pBufferMemoryBarriers,
                          uint32_t imageMemoryBarrierCount,
                          const VkImageMemoryBarrier *pImageMemoryBarriers) {
    (void)commandBuffer;
    (void)dependencyFlags;
    (void)bufferMemoryBarrierCount;
    (void)pBufferMemoryBarriers;
    (void)imageMemoryBarrierCount;
    (void)pImageMemoryBarriers;
    assert(memoryBarrierCount == 1);
    unsigned src = pMemoryBarriers->srcAccessMask, dst = pMemoryBarriers->dstAccessMask;
    if (phase == 3) {
        assert(srcStageMask == 4096 && dstStageMask == 18432 && src == 4096 && dst == 8288);
        phase = 4;
    } else if (!phase) {
        assert(srcStageMask == 16384 && dstStageMask == 2048 && src == 16384 && dst == 96);
        phase = 1;
    } else {
        assert(phase == 2 && srcStageMask == 2048 && dstStageMask == 16384 && src == 64 &&
               dst == 8192);
        phase = 4;
    }
}
void vkCmdBindPipeline(VkCommandBuffer commandBuffer, VkPipelineBindPoint pipelineBindPoint,
                       VkPipeline pipeline) {
    (void)commandBuffer;
    (void)pipelineBindPoint;
    (void)pipeline;
}
void vkCmdBindDescriptorSets(VkCommandBuffer commandBuffer, VkPipelineBindPoint pipelineBindPoint,
                             VkPipelineLayout layout, uint32_t firstSet,
                             uint32_t descriptorSetCount, const VkDescriptorSet *pDescriptorSets,
                             uint32_t dynamicOffsetCount, const uint32_t *pDynamicOffsets) {
    (void)commandBuffer;
    (void)pipelineBindPoint;
    (void)layout;
    (void)firstSet;
    (void)descriptorSetCount;
    (void)pDescriptorSets;
    (void)dynamicOffsetCount;
    (void)pDynamicOffsets;
}
void vkCmdDispatch(VkCommandBuffer commandBuffer, uint32_t groupCountX, uint32_t groupCountY,
                   uint32_t groupCountZ) {
    (void)commandBuffer;
    assert(phase == 1 && groupCountX == 2 && groupCountY == 1 && groupCountZ == 1);
    phase = 2;
    dispatches++;
}
VkResult vkQueueSubmit(VkQueue queue, uint32_t submitCount, const VkSubmitInfo *pSubmits,
                       VkFence fence) {
    (void)queue;
    (void)fence;
    assert(phase == 4 && submitCount == 1 && pSubmits->commandBufferCount == 1);
    phase = 0;
    if (is("submit"))
        return -1;
    return 0;
}
VkResult vkQueueWaitIdle(VkQueue queue) {
    (void)queue;
    if (is("wait"))
        return -1;
    return 0;
}

"#;
const HARNESS: &str = r#"
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>
static int closes;
static int tracked_close(void *lib) {
    closes++;
    return dlclose(lib);
}
#define dlclose tracked_close
#include "silex_gpu_rt_vk.c"
extern const char *mode;
extern const void *original;
extern void check_cleanup(VkInstance, VkDevice, unsigned);
extern unsigned flushes, invalidates, dispatches, fills, pools;
static uint32_t words[2048];
static size_t n;
static void emit(const uint32_t *p, size_t len) {
    assert(n + len <= 2048);
    memcpy(words + n, p, len * 4);
    n += len;
}
#define OP(op, ...)                                                                                \
    do {                                                                                           \
        uint32_t operands[] = {__VA_ARGS__};                                                       \
        size_t len = sizeof operands / 4;                                                          \
        words[n++] = (uint32_t)((len + 1) << 16) | (op);                                           \
        emit(operands, len);                                                                       \
    } while (0)
static void string_op(const char *line) {
    size_t len = (strlen(line) + 4) / 4;
    words[n++] = (uint32_t)((len + 1) << 16) | 330;
    memset(words + n, 0, len * 4);
    memcpy(words + n, line, strlen(line));
    n += len;
}
#define CASE(x) (!strcmp(test, x))
/* Minimal compute module with a real entry function. Change one property
 * at a time so that each negative control tests a distinct predicate. */
static void fixture(const char *test) {
    n = 0;
    uint32_t h[] = {0x07230203, 0x10500, 0, 64, 0};
    emit(h, 5);
    OP(17, 1);
    OP(17, 11);
    if (CASE("capability")) {
        OP(17, 2);
    }
    OP(14, 0, 1);
    if (CASE("zero")) {
        OP(15, 5, 1, 107);
    } else {
        OP(15, CASE("model") ? 4 : 5, 1, 107, 24, 10, 25, 11, 12, 27, 13, 14, 26);
    }
    if (CASE("duplicate")) {
        OP(15, 5, 2, 107);
    }
    OP(16, 1, 17, 64, CASE("ly") ? 2 : 1, 1);
    OP(5, 1, 107); /* OpName is the last debug instruction before injection. */
    const char *tokens = CASE("zero")    ? "none"
                         : CASE("ro")    ? "ro2@gpu,u64@host,ro2@gpu"
                         : CASE("rw")    ? "rw4@gpu,u64@host,rw4@gpu"
                         : CASE("wide")  ? "ro16@gpu,u64@host,rw4@gpu"
                         : CASE("wider") ? "ro2@gpu,u64@host,rw32@gpu"
                                         : "ro2@gpu,u64@host,rw4@gpu";
    char line[256];
    snprintf(line, sizeof line, "silex.spv.abi.v2 %s local_size_x=%u shared_bytes=%u args=%s",
             CASE("name") ? "z" : "k", CASE("local") ? 32u : 64u, CASE("shared") ? 17u : 0u,
             tokens);
    if (!CASE("missing"))
        string_op(line);
    if (CASE("repeat"))
        string_op(line);
    if (CASE("extra"))
        string_op("silex.spv.abi.v2 x local_size_x=64 shared_bytes=0 args=none");
    if (!CASE("zero")) {
        OP(71, 24, 11, 26); /* WorkgroupId */
        OP(71, 25, 11, 27); /* LocalInvocationId */
        OP(71, 26, 11, 24); /* NumWorkgroups */
        if (CASE("workgroup_size")) {
            OP(71, 31, 11, 25);
        }
        OP(71, 5, 6, 8);
        OP(71, 6, 2);
        OP(72, 6, 0, 35, 0);
        if (CASE("bad_member")) {
            OP(72, 6, 1, 24);
        }
        if (CASE("member")) {
            OP(72, 6, 0, 24);
        }
        for (unsigned i = 0; i < 5; i++) {
            OP(71, 10 + i, 34, CASE("set1") && i == 0);
            OP(71, 10 + i, 33, (CASE("gap") && i == 4) ? 5 : (CASE("same") && i == 1) ? 0 : i);
            if (!CASE("member") && !(CASE("data") && i == 0) && !(CASE("length") && i == 1) &&
                !(CASE("scalar") && i == 2) && (i != 3 || CASE("ro"))) {
                OP(71, 10 + i, 24);
            }
        }
    }
    OP(19, 2);
    OP(33, 3, 2);
    if (!CASE("zero")) {
        OP(21, 4, 64, 0);
        OP(29, 5, 4);
        if (CASE("two_members")) {
            OP(30, 6, 4, 5);
        } else {
            OP(30, 6, 5);
        }
        OP(30, 8, 4, 4); /* OpUMulExtended result */
        OP(21, 21, 32, 0);
        OP(23, 22, 21, 3);
        OP(32, 23, 1, 22);
        OP(59, 23, 24, 1);
        OP(59, 23, 25, 1);
        OP(59, 23, 26, 1);
        OP(32, 28, 4, 4);
        OP(59, 28, 27, 4);
        OP(43, 4, 29, 64, 0);
        if (CASE("workgroup_size")) {
            OP(43, 21, 32, 64);
            OP(43, 21, 33, 1);
            OP(44, 22, 31, 32, 33, 33);
        }
        OP(32, 7, 12, 6);
        for (unsigned i = 0; i < 5; i++) {
            OP(59, 7, 10 + i, CASE("uniform") ? 2 : CASE("push") ? 9 : 12);
        }
    }
    OP(54, 2, 1, 0, 3);
    OP(248, 20);
    if (!CASE("zero")) {
        OP(151, 8, 30, 29, 29); /* OpUMulExtended */
    }
    words[n++] = (1u << 16) | 253;
    words[n++] = (1u << 16) | 56;
    if (CASE("magic"))
        words[0] = 0;
    if (CASE("version"))
        words[1]++;
    if (CASE("bound"))
        words[3] = 0;
    if (CASE("schema"))
        words[4] = 1;
    if (CASE("truncated"))
        words[n - 1] = 0xffff0000;
    if (CASE("wordcount"))
        words[5] = 0;
}
static silex_gpu_session_t s;
static silex_gpu_stream_t t;
static silex_gpu_buffer_t x, y;
static silex_gpu_kernel_t k;
static silex_gpu_module_t m;
static silex_gpu_launch_desc_t desc = {2, 1, 1, 64, 1, 1, 0, 0};
static silex_gpu_arg_t a[3];
static Status load(const char *test) {
    fixture(test);
    unsigned char unaligned[sizeof words + 1];
    memcpy(unaligned + 1, words, n * 4);
    original = unaligned + 1;
    return silex_gpu_module_load(s, 2, unaligned + 1, n * 4, &m);
}
static void kernel(void) { assert(!silex_gpu_kernel_get(s, m, "k", 1, &k)); }
static Status run(void) { return silex_gpu_launch(s, t, k, &desc, a, 3); }
static void setup(void) {
    assert(!silex_gpu_session_open(0, 0, 0, &s));
    assert(!silex_gpu_stream_create(s, &t));
    assert(!silex_gpu_buffer_alloc(s, 1022, 0, &x));
    assert(!silex_gpu_buffer_alloc(s, 1022, 0, &y));
    for (size_t i=0; i<1024; i++) assert(resources[x.id].alloc.mapped[i]==0);
    a[0] = (silex_gpu_arg_t){1, 0, x, 256, 3, 2, 0, 0};
    a[1] = (silex_gpu_arg_t){.kind = 3, .scalar_u64 = 42};
    a[2] = (silex_gpu_arg_t){2, 0, y, 256, 3, 4, 0, 0};
}
static void teardown(void) {
    assert(!silex_gpu_session_close(s));
    silex_gpu_rt_shutdown();
    assert(!silex_gpu_rt_init(2));
}
static void boundaries(void) {
    assert(silex_gpu_module_load(s, 1, NULL, 0, &m) == SILEX_GPU_ERR_UNSUPPORTED);
    const char *bad[] = {"data",    "length",  "scalar", "name",       "local",     "shared",
                         "missing", "extra",   "repeat", "duplicate",  "gap",       "same",
                         "set1",    "model",   "ly",     "capability", "uniform",   "push",
                         "magic",   "version", "schema", "bound",      "wordcount", "truncated"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        assert(load(bad[i]) == INVALID);
        assert(!m.id);
    }
    assert(load("two_members") == SILEX_GPU_ERR_MODULE_INVALID);
    assert(load("bad_member") == SILEX_GPU_ERR_MODULE_INVALID);
    assert(load("workgroup_size") == SILEX_GPU_ERR_MODULE_INVALID);
    assert(load("wide") == SILEX_GPU_ERR_UNSUPPORTED);
    assert(load("wider") == SILEX_GPU_ERR_UNSUPPORTED);
    assert(!load("member"));
    kernel();
    assert(!silex_gpu_module_unload(s, m));
    assert(run() == SILEX_GPU_ERR_STALE_HANDLE);
    for (int rw = 0; rw <= 1; rw++) {
        assert(!load(rw ? "rw" : "ro"));
        kernel();
        silex_gpu_arg_t saved = a[rw ? 0 : 2];
        a[rw ? 0 : 2] = a[rw ? 2 : 0];
        assert(run() == BAD_LAUNCH);
        a[rw ? 0 : 2] = saved;
        assert(!silex_gpu_module_unload(s, m));
    }
    assert(!load("mixed"));
    kernel();
    assert(!run());
    assert(dispatches == 1);
    silex_gpu_arg_t saved[3];
    memcpy(saved, a, sizeof a);
#define REJECT(change, expected)                                                                   \
    do {                                                                                           \
        change;                                                                                    \
        assert(run() == (expected));                                                               \
        memcpy(a, saved, sizeof a);                                                                \
    } while (0)
    REJECT((a[0] = saved[1], a[1] = saved[0]), BAD_LAUNCH);
    REJECT(a[0]._pad = 1, BAD_LAUNCH);
    REJECT(a[0].elem_bytes = 4, BAD_LAUNCH);
    REJECT(a[0].elem_bytes = 16, SILEX_GPU_ERR_UNSUPPORTED);
    REJECT(a[0].elem_bytes = 32, SILEX_GPU_ERR_UNSUPPORTED);
    REJECT(a[1].buffer = x, BAD_LAUNCH);
    REJECT(a[1].byte_offset = 1, BAD_LAUNCH);
    REJECT(a[0].byte_offset = 8, BAD_LAUNCH);
    REJECT(a[0].elem_count = UINT64_MAX, BAD_LAUNCH);
    REJECT(a[0].elem_count = 96, BAD_LAUNCH);
    REJECT(a[2].elem_count = 0, BAD_LAUNCH);
    REJECT(a[2].buffer = x, BAD_LAUNCH);
    REJECT(a[2].protection = 1, SILEX_GPU_ERR_PROTECTION_MISMATCH);
    REJECT(a[2].scalar_u64 = 3, BAD_LAUNCH);
    assert(silex_gpu_launch(s, t, k, &desc, a, 65) == BAD_LAUNCH);
    assert(silex_gpu_launch(s, t, k, &desc, a, 2) == BAD_LAUNCH);
    silex_gpu_launch_desc_t old = desc;
#define BAD_DESC(field, value)                                                                     \
    do {                                                                                           \
        desc.field = value;                                                                        \
        assert(run() == BAD_LAUNCH);                                                               \
        desc = old;                                                                                \
    } while (0)
    BAD_DESC(grid_x, 0);
    BAD_DESC(grid_x, 5);
    BAD_DESC(grid_y, 2);
    BAD_DESC(grid_z, 2);
    BAD_DESC(block_x, 32);
    BAD_DESC(block_y, 2);
    BAD_DESC(block_z, 2);
    BAD_DESC(flags, 1);
    BAD_DESC(shared_mem_bytes, 1);
    mode = "empty";
    a[0].elem_count = 0;
    assert(!run());
    a[0] = saved[0];
    mode = "zero";
    unsigned before = pools;
    assert(!load("zero"));
    kernel();
    assert(!silex_gpu_launch(s, t, k, &desc, NULL, 0));
    assert(pools == before);
    mode = "";
}
static void transfers(void) {
    uint64_t done = 0, word = 123;
#define COPY(off, len, dir) silex_gpu_transfer(s, t, x, off, &word, 8, len, dir, 0, &done)
    assert(!COPY(0, 8, 2) && word == 0 && done == 8);
    word = 42;
    assert(!COPY(1014, 8, 1));
    word = 0;
    assert(!COPY(1014, 8, 2) && word == 42);
    assert(COPY(1015, 8, 1) == SILEX_GPU_ERR_OUT_OF_RANGE && !done);
    assert(COPY(UINT64_MAX, 8, 1) == SILEX_GPU_ERR_OUT_OF_RANGE);
    assert(COPY(0, 9, 1) == SILEX_GPU_ERR_OUT_OF_RANGE);
    assert(COPY(0, 8, 3) == SILEX_GPU_ERR_DIRECTION_MISMATCH);
    assert(silex_gpu_transfer(s, t, x, 0, &word, 8, 8, 1, 1, &done) ==
           SILEX_GPU_ERR_PROTECTION_MISMATCH);
    assert(silex_gpu_transfer(s, t, x, 0, &word, 8, 8, 1, 0, &word) == SILEX_GPU_ERR_INVALID_ARG &&
           word == 42);
    assert(flushes >= 3 && invalidates >= 2);
    assert(!silex_gpu_buffer_wipe(s, t, x));
    assert(!COPY(1014, 8, 2) && !word);
    assert(!silex_gpu_buffer_free(s, x));
    assert(fills == 2);
    assert(COPY(0, 8, 2) == SILEX_GPU_ERR_STALE_HANDLE);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const char *test = argv[1];
    if (CASE("fixture")) {
        for (int i=0;i<2;i++) {
            fixture(i ? "mixed" : "missing");
            FILE *file=fopen(i ? "expected.spv" : "raw.spv","wb");
            assert(file && fwrite(words,4,n,file)==n);
            assert(!fclose(file));
        }
        return 0;
    }
    assert(silex_gpu_rt_init(1) == SILEX_GPU_ERR_ABI_MISMATCH);
    assert(!silex_gpu_rt_init(2));
    assert(silex_gpu_session_open(1, 0, 0, &s) == SILEX_GPU_ERR_UNSUPPORTED);
    assert(silex_gpu_session_open(0, 1, 0, &s) == SILEX_GPU_ERR_ATTESTATION_REQUIRED && !library);
    assert(silex_gpu_session_open(0, 0, 1, &s) == SILEX_GPU_ERR_OUT_OF_RANGE);
    const char *unsupported[] = {"old", "i8", "i16", "i64", "f64", "robust", "queue"};
    for (unsigned i = 0; i < sizeof unsupported / sizeof *unsupported; i++) {
        mode = unsupported[i];
        assert(silex_gpu_session_open(0, 0, 0, &s) == SILEX_GPU_ERR_UNSUPPORTED);
    }
    mode = "";
    if (CASE("limits")) {
        const char *limits[] = {"set", "stage", "invocations", "size"};
        for (unsigned i = 0; i < 4; i++) {
            mode = limits[i];
            setup();
            assert(load("mixed") == INVALID);
            teardown();
        }
        mode = "round";
        assert(!silex_gpu_session_open(0, 0, 0, &s));
        assert(silex_gpu_buffer_alloc(s, 1022, 0, &x) == SILEX_GPU_ERR_OUT_OF_RANGE);
        teardown();
        return 0;
    }
    setup();
    if (CASE("normal")) {
        uint8_t nonce[32] = {0};
        uint64_t len = 1;
        assert(silex_gpu_attest(s, nonce, 31, NULL, 0, &len) == SILEX_GPU_ERR_INVALID_ARG && !len);
        assert(silex_gpu_attest(s, nonce, 32, NULL, 0, &len) == SILEX_GPU_ERR_ATTESTATION_REQUIRED);
        assert(silex_gpu_attest(s, nonce, 32, nonce, 32, &len) == SILEX_GPU_ERR_INVALID_ARG);
        silex_gpu_buffer_t b;
        assert(silex_gpu_buffer_alloc(s, 1025, 0, &b) == SILEX_GPU_ERR_OUT_OF_RANGE);
        assert(silex_gpu_buffer_alloc(s, 0, 0, &b) == SILEX_GPU_ERR_INVALID_ARG);
        assert(silex_gpu_buffer_alloc(s, 8, 1, &b) == SILEX_GPU_ERR_PROTECTION_MISMATCH);
        silex_gpu_session_t other;
        assert(!silex_gpu_session_open(0, 0, 0, &other));
        assert(silex_gpu_buffer_free(other, x) == SILEX_GPU_ERR_FOREIGN_HANDLE);
        assert(!silex_gpu_session_close(other));
        boundaries();
        transfers();
        silex_gpu_session_t old = s;
        silex_gpu_stream_t stale = t;
        assert(!silex_gpu_stream_destroy(s, t));
        resources[t.id].generation = UINT32_MAX - 1;
        assert(!silex_gpu_stream_create(s, &t) && t.generation == UINT32_MAX - 1);
        assert(!silex_gpu_stream_destroy(s, t));
        silex_gpu_rt_shutdown();
        assert(!silex_gpu_rt_init(2));
        mode = "coherent";
        setup();
        assert(t.id != stale.id && resources[stale.id].generation == UINT32_MAX);
        assert(silex_gpu_session_close(old) == SILEX_GPU_ERR_STALE_HANDLE);
        assert(silex_gpu_stream_sync(s, stale) == SILEX_GPU_ERR_STALE_HANDLE);
        assert(!silex_gpu_stream_sync(s, t));
        teardown();
        assert(closes == 2);
        return 0;
    }
    if (CASE("real")) {
        FILE *f = fopen("out/m.spv", "rb");
        assert(f);
        static unsigned char data[1 << 20];
        size_t size = fread(data, 1, sizeof data, f);
        assert(feof(f));
        fclose(f);
        original = data;
        assert(!silex_gpu_module_load(s, 2, data, size, &m));
        kernel();
        assert(!run());
        teardown();
        return 0;
    }
    assert(!load("mixed"));
    kernel();
    Context poisoned = resources[s.id].ctx;
    void *loader = library;
    silex_gpu_session_t old = s;
    if (CASE("closewipe") || CASE("shutdownwipe")) {
        mode = "wait";
        if (CASE("closewipe")) {
            assert(silex_gpu_session_close(s) == SILEX_GPU_ERR_DEVICE_FAULT);
            assert(silex_gpu_session_close(s) == SILEX_GPU_ERR_STALE_HANDLE);
        }
        silex_gpu_rt_shutdown();
        assert(fills == 1);
        assert(!silex_gpu_rt_init(2));
    } else {
        mode = CASE("launch") ? "wait" : test;
        Status result = (CASE("launch") || CASE("stagewipe")) ? run() : silex_gpu_buffer_free(s, x);
        assert(result == SILEX_GPU_ERR_DEVICE_FAULT);
        assert(silex_gpu_stream_sync(s, t) == SILEX_GPU_ERR_SESSION_POISONED);
        assert(silex_gpu_module_unload(s, m) == SILEX_GPU_ERR_SESSION_POISONED);
        teardown();
    }
    assert(silex_gpu_session_close(old) == SILEX_GPU_ERR_STALE_HANDLE);
    check_cleanup(poisoned.instance, poisoned.device, 0);
    assert(loader && library == loader && !closes);
    mode = "";
    setup();
    assert(!load("mixed"));
    Context clean = resources[s.id].ctx;
    assert(clean.instance != poisoned.instance && clean.device != poisoned.device);
    teardown();
    check_cleanup(clean.instance, clean.device, 1);
    check_cleanup(poisoned.instance, poisoned.device, 0);
    assert(library == loader && !closes);
    return 0;
}

"#;
