/* Vulkan 1.2 compute for Linux LP64. macOS support is mock-only.
 * The host must authenticate trusted silexc --emit=spv-bin output against
 * its trusted spirv_sha256 before loading. The loader, its environment and
 * the ICD are trusted. ABI checks and robustBufferAccess cannot sandbox
 * arbitrary shaders. Each 1, 2, 4 or 8 byte element occupies an 8-byte
 * storage word. Slice offsets and descriptor ranges use storage bytes.
 */
#include "../include/silex_gpu_rt.h"
#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#ifndef SILEX_VULKAN_LOADER_PATH
#define SILEX_VULKAN_LOADER_PATH ""
#endif

/* LP64 ABI declarations from Khronos Vulkan-Headers v1.2.198
 * Copyright 2015-2021 The Khronos Group Inc. SPDX-License-Identifier: Apache-2.0 */
#ifndef VK_VERSION_1_2
typedef uint32_t VkStructureType;
typedef uint32_t VkInstanceCreateFlags;
typedef uint32_t VkBool32;
typedef uint64_t VkDeviceSize;
typedef uint32_t VkSampleCountFlags;
typedef uint32_t VkPhysicalDeviceType;
typedef uint32_t VkMemoryPropertyFlags;
typedef uint32_t VkMemoryHeapFlags;
typedef uint32_t VkQueueFlags;
typedef uint32_t VkDeviceQueueCreateFlags;
typedef uint32_t VkDeviceCreateFlags;
typedef uint32_t VkBufferCreateFlags;
typedef uint32_t VkBufferUsageFlags;
typedef uint32_t VkSharingMode;
typedef struct VkDeviceMemory_T *VkDeviceMemory;
typedef uint32_t VkShaderModuleCreateFlags;
typedef uint32_t VkDescriptorType;
typedef uint32_t VkShaderStageFlags;
typedef struct VkSampler_T *VkSampler;
typedef uint32_t VkDescriptorSetLayoutCreateFlags;
typedef uint32_t VkPipelineLayoutCreateFlags;
typedef struct VkDescriptorSetLayout_T *VkDescriptorSetLayout;
typedef struct VkPushConstantRange VkPushConstantRange;
typedef uint32_t VkPipelineShaderStageCreateFlags;
typedef uint32_t VkShaderStageFlagBits;
typedef struct VkShaderModule_T *VkShaderModule;
typedef struct VkSpecializationInfo VkSpecializationInfo;
typedef uint32_t VkPipelineCreateFlags;
typedef struct VkPipelineLayout_T *VkPipelineLayout;
typedef struct VkPipeline_T *VkPipeline;
typedef uint32_t VkDescriptorPoolCreateFlags;
typedef struct VkDescriptorPool_T *VkDescriptorPool;
typedef struct VkBuffer_T *VkBuffer;
typedef struct VkDescriptorSet_T *VkDescriptorSet;
typedef struct VkDescriptorImageInfo VkDescriptorImageInfo;
typedef struct VkBufferView_T *VkBufferView;
typedef uint32_t VkCommandPoolCreateFlags;
typedef struct VkCommandPool_T *VkCommandPool;
typedef uint32_t VkCommandBufferLevel;
typedef uint32_t VkCommandBufferUsageFlags;
typedef struct VkCommandBufferInheritanceInfo VkCommandBufferInheritanceInfo;
typedef uint32_t VkAccessFlags;
typedef struct VkSemaphore_T *VkSemaphore;
typedef uint32_t VkPipelineStageFlags;
typedef struct VkCommandBuffer_T *VkCommandBuffer;
typedef int32_t VkResult;
typedef struct VkAllocationCallbacks VkAllocationCallbacks;
typedef struct VkInstance_T *VkInstance;
typedef struct VkPhysicalDevice_T *VkPhysicalDevice;
typedef struct VkDevice_T *VkDevice;
typedef struct VkQueue_T *VkQueue;
typedef uint32_t VkMemoryMapFlags;
typedef struct VkPipelineCache_T *VkPipelineCache;
typedef struct VkCopyDescriptorSet VkCopyDescriptorSet;
typedef uint32_t VkDependencyFlags;
typedef struct VkBufferMemoryBarrier VkBufferMemoryBarrier;
typedef struct VkImageMemoryBarrier VkImageMemoryBarrier;
typedef uint32_t VkPipelineBindPoint;
typedef struct VkFence_T *VkFence;
typedef struct VkExtent3D {
    uint32_t width;
    uint32_t height;
    uint32_t depth;
} VkExtent3D;
typedef struct VkApplicationInfo {
    VkStructureType sType;
    const void *pNext;
    const char *pApplicationName;
    uint32_t applicationVersion;
    const char *pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
} VkApplicationInfo;
typedef struct VkInstanceCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkInstanceCreateFlags flags;
    const VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo;
typedef struct VkPhysicalDeviceFeatures {
    VkBool32 robustBufferAccess;
    VkBool32 fullDrawIndexUint32;
    VkBool32 imageCubeArray;
    VkBool32 independentBlend;
    VkBool32 geometryShader;
    VkBool32 tessellationShader;
    VkBool32 sampleRateShading;
    VkBool32 dualSrcBlend;
    VkBool32 logicOp;
    VkBool32 multiDrawIndirect;
    VkBool32 drawIndirectFirstInstance;
    VkBool32 depthClamp;
    VkBool32 depthBiasClamp;
    VkBool32 fillModeNonSolid;
    VkBool32 depthBounds;
    VkBool32 wideLines;
    VkBool32 largePoints;
    VkBool32 alphaToOne;
    VkBool32 multiViewport;
    VkBool32 samplerAnisotropy;
    VkBool32 textureCompressionETC2;
    VkBool32 textureCompressionASTC_LDR;
    VkBool32 textureCompressionBC;
    VkBool32 occlusionQueryPrecise;
    VkBool32 pipelineStatisticsQuery;
    VkBool32 vertexPipelineStoresAndAtomics;
    VkBool32 fragmentStoresAndAtomics;
    VkBool32 shaderTessellationAndGeometryPointSize;
    VkBool32 shaderImageGatherExtended;
    VkBool32 shaderStorageImageExtendedFormats;
    VkBool32 shaderStorageImageMultisample;
    VkBool32 shaderStorageImageReadWithoutFormat;
    VkBool32 shaderStorageImageWriteWithoutFormat;
    VkBool32 shaderUniformBufferArrayDynamicIndexing;
    VkBool32 shaderSampledImageArrayDynamicIndexing;
    VkBool32 shaderStorageBufferArrayDynamicIndexing;
    VkBool32 shaderStorageImageArrayDynamicIndexing;
    VkBool32 shaderClipDistance;
    VkBool32 shaderCullDistance;
    VkBool32 shaderFloat64;
    VkBool32 shaderInt64;
    VkBool32 shaderInt16;
    VkBool32 shaderResourceResidency;
    VkBool32 shaderResourceMinLod;
    VkBool32 sparseBinding;
    VkBool32 sparseResidencyBuffer;
    VkBool32 sparseResidencyImage2D;
    VkBool32 sparseResidencyImage3D;
    VkBool32 sparseResidency2Samples;
    VkBool32 sparseResidency4Samples;
    VkBool32 sparseResidency8Samples;
    VkBool32 sparseResidency16Samples;
    VkBool32 sparseResidencyAliased;
    VkBool32 variableMultisampleRate;
    VkBool32 inheritedQueries;
} VkPhysicalDeviceFeatures;
typedef struct VkPhysicalDeviceFeatures2 {
    VkStructureType sType;
    void *pNext;
    VkPhysicalDeviceFeatures features;
} VkPhysicalDeviceFeatures2;
typedef struct VkPhysicalDeviceVulkan12Features {
    VkStructureType sType;
    void *pNext;
    VkBool32 samplerMirrorClampToEdge;
    VkBool32 drawIndirectCount;
    VkBool32 storageBuffer8BitAccess;
    VkBool32 uniformAndStorageBuffer8BitAccess;
    VkBool32 storagePushConstant8;
    VkBool32 shaderBufferInt64Atomics;
    VkBool32 shaderSharedInt64Atomics;
    VkBool32 shaderFloat16;
    VkBool32 shaderInt8;
    VkBool32 descriptorIndexing;
    VkBool32 shaderInputAttachmentArrayDynamicIndexing;
    VkBool32 shaderUniformTexelBufferArrayDynamicIndexing;
    VkBool32 shaderStorageTexelBufferArrayDynamicIndexing;
    VkBool32 shaderUniformBufferArrayNonUniformIndexing;
    VkBool32 shaderSampledImageArrayNonUniformIndexing;
    VkBool32 shaderStorageBufferArrayNonUniformIndexing;
    VkBool32 shaderStorageImageArrayNonUniformIndexing;
    VkBool32 shaderInputAttachmentArrayNonUniformIndexing;
    VkBool32 shaderUniformTexelBufferArrayNonUniformIndexing;
    VkBool32 shaderStorageTexelBufferArrayNonUniformIndexing;
    VkBool32 descriptorBindingUniformBufferUpdateAfterBind;
    VkBool32 descriptorBindingSampledImageUpdateAfterBind;
    VkBool32 descriptorBindingStorageImageUpdateAfterBind;
    VkBool32 descriptorBindingStorageBufferUpdateAfterBind;
    VkBool32 descriptorBindingUniformTexelBufferUpdateAfterBind;
    VkBool32 descriptorBindingStorageTexelBufferUpdateAfterBind;
    VkBool32 descriptorBindingUpdateUnusedWhilePending;
    VkBool32 descriptorBindingPartiallyBound;
    VkBool32 descriptorBindingVariableDescriptorCount;
    VkBool32 runtimeDescriptorArray;
    VkBool32 samplerFilterMinmax;
    VkBool32 scalarBlockLayout;
    VkBool32 imagelessFramebuffer;
    VkBool32 uniformBufferStandardLayout;
    VkBool32 shaderSubgroupExtendedTypes;
    VkBool32 separateDepthStencilLayouts;
    VkBool32 hostQueryReset;
    VkBool32 timelineSemaphore;
    VkBool32 bufferDeviceAddress;
    VkBool32 bufferDeviceAddressCaptureReplay;
    VkBool32 bufferDeviceAddressMultiDevice;
    VkBool32 vulkanMemoryModel;
    VkBool32 vulkanMemoryModelDeviceScope;
    VkBool32 vulkanMemoryModelAvailabilityVisibilityChains;
    VkBool32 shaderOutputViewportIndex;
    VkBool32 shaderOutputLayer;
    VkBool32 subgroupBroadcastDynamicId;
} VkPhysicalDeviceVulkan12Features;
typedef struct VkPhysicalDeviceLimits {
    uint32_t maxImageDimension1D;
    uint32_t maxImageDimension2D;
    uint32_t maxImageDimension3D;
    uint32_t maxImageDimensionCube;
    uint32_t maxImageArrayLayers;
    uint32_t maxTexelBufferElements;
    uint32_t maxUniformBufferRange;
    uint32_t maxStorageBufferRange;
    uint32_t maxPushConstantsSize;
    uint32_t maxMemoryAllocationCount;
    uint32_t maxSamplerAllocationCount;
    VkDeviceSize bufferImageGranularity;
    VkDeviceSize sparseAddressSpaceSize;
    uint32_t maxBoundDescriptorSets;
    uint32_t maxPerStageDescriptorSamplers;
    uint32_t maxPerStageDescriptorUniformBuffers;
    uint32_t maxPerStageDescriptorStorageBuffers;
    uint32_t maxPerStageDescriptorSampledImages;
    uint32_t maxPerStageDescriptorStorageImages;
    uint32_t maxPerStageDescriptorInputAttachments;
    uint32_t maxPerStageResources;
    uint32_t maxDescriptorSetSamplers;
    uint32_t maxDescriptorSetUniformBuffers;
    uint32_t maxDescriptorSetUniformBuffersDynamic;
    uint32_t maxDescriptorSetStorageBuffers;
    uint32_t maxDescriptorSetStorageBuffersDynamic;
    uint32_t maxDescriptorSetSampledImages;
    uint32_t maxDescriptorSetStorageImages;
    uint32_t maxDescriptorSetInputAttachments;
    uint32_t maxVertexInputAttributes;
    uint32_t maxVertexInputBindings;
    uint32_t maxVertexInputAttributeOffset;
    uint32_t maxVertexInputBindingStride;
    uint32_t maxVertexOutputComponents;
    uint32_t maxTessellationGenerationLevel;
    uint32_t maxTessellationPatchSize;
    uint32_t maxTessellationControlPerVertexInputComponents;
    uint32_t maxTessellationControlPerVertexOutputComponents;
    uint32_t maxTessellationControlPerPatchOutputComponents;
    uint32_t maxTessellationControlTotalOutputComponents;
    uint32_t maxTessellationEvaluationInputComponents;
    uint32_t maxTessellationEvaluationOutputComponents;
    uint32_t maxGeometryShaderInvocations;
    uint32_t maxGeometryInputComponents;
    uint32_t maxGeometryOutputComponents;
    uint32_t maxGeometryOutputVertices;
    uint32_t maxGeometryTotalOutputComponents;
    uint32_t maxFragmentInputComponents;
    uint32_t maxFragmentOutputAttachments;
    uint32_t maxFragmentDualSrcAttachments;
    uint32_t maxFragmentCombinedOutputResources;
    uint32_t maxComputeSharedMemorySize;
    uint32_t maxComputeWorkGroupCount[3];
    uint32_t maxComputeWorkGroupInvocations;
    uint32_t maxComputeWorkGroupSize[3];
    uint32_t subPixelPrecisionBits;
    uint32_t subTexelPrecisionBits;
    uint32_t mipmapPrecisionBits;
    uint32_t maxDrawIndexedIndexValue;
    uint32_t maxDrawIndirectCount;
    float maxSamplerLodBias;
    float maxSamplerAnisotropy;
    uint32_t maxViewports;
    uint32_t maxViewportDimensions[2];
    float viewportBoundsRange[2];
    uint32_t viewportSubPixelBits;
    size_t minMemoryMapAlignment;
    VkDeviceSize minTexelBufferOffsetAlignment;
    VkDeviceSize minUniformBufferOffsetAlignment;
    VkDeviceSize minStorageBufferOffsetAlignment;
    int32_t minTexelOffset;
    uint32_t maxTexelOffset;
    int32_t minTexelGatherOffset;
    uint32_t maxTexelGatherOffset;
    float minInterpolationOffset;
    float maxInterpolationOffset;
    uint32_t subPixelInterpolationOffsetBits;
    uint32_t maxFramebufferWidth;
    uint32_t maxFramebufferHeight;
    uint32_t maxFramebufferLayers;
    VkSampleCountFlags framebufferColorSampleCounts;
    VkSampleCountFlags framebufferDepthSampleCounts;
    VkSampleCountFlags framebufferStencilSampleCounts;
    VkSampleCountFlags framebufferNoAttachmentsSampleCounts;
    uint32_t maxColorAttachments;
    VkSampleCountFlags sampledImageColorSampleCounts;
    VkSampleCountFlags sampledImageIntegerSampleCounts;
    VkSampleCountFlags sampledImageDepthSampleCounts;
    VkSampleCountFlags sampledImageStencilSampleCounts;
    VkSampleCountFlags storageImageSampleCounts;
    uint32_t maxSampleMaskWords;
    VkBool32 timestampComputeAndGraphics;
    float timestampPeriod;
    uint32_t maxClipDistances;
    uint32_t maxCullDistances;
    uint32_t maxCombinedClipAndCullDistances;
    uint32_t discreteQueuePriorities;
    float pointSizeRange[2];
    float lineWidthRange[2];
    float pointSizeGranularity;
    float lineWidthGranularity;
    VkBool32 strictLines;
    VkBool32 standardSampleLocations;
    VkDeviceSize optimalBufferCopyOffsetAlignment;
    VkDeviceSize optimalBufferCopyRowPitchAlignment;
    VkDeviceSize nonCoherentAtomSize;
} VkPhysicalDeviceLimits;
typedef struct VkPhysicalDeviceSparseProperties {
    VkBool32 residencyStandard2DBlockShape;
    VkBool32 residencyStandard2DMultisampleBlockShape;
    VkBool32 residencyStandard3DBlockShape;
    VkBool32 residencyAlignedMipSize;
    VkBool32 residencyNonResidentStrict;
} VkPhysicalDeviceSparseProperties;
typedef struct VkPhysicalDeviceProperties {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    VkPhysicalDeviceType deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
    VkPhysicalDeviceLimits limits;
    VkPhysicalDeviceSparseProperties sparseProperties;
} VkPhysicalDeviceProperties;
typedef struct VkMemoryType {
    VkMemoryPropertyFlags propertyFlags;
    uint32_t heapIndex;
} VkMemoryType;
typedef struct VkMemoryHeap {
    VkDeviceSize size;
    VkMemoryHeapFlags flags;
} VkMemoryHeap;
typedef struct VkPhysicalDeviceMemoryProperties {
    uint32_t memoryTypeCount;
    VkMemoryType memoryTypes[32];
    uint32_t memoryHeapCount;
    VkMemoryHeap memoryHeaps[16];
} VkPhysicalDeviceMemoryProperties;
typedef struct VkQueueFamilyProperties {
    VkQueueFlags queueFlags;
    uint32_t queueCount;
    uint32_t timestampValidBits;
    VkExtent3D minImageTransferGranularity;
} VkQueueFamilyProperties;
typedef struct VkDeviceQueueCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkDeviceQueueCreateFlags flags;
    uint32_t queueFamilyIndex;
    uint32_t queueCount;
    const float *pQueuePriorities;
} VkDeviceQueueCreateInfo;
typedef struct VkDeviceCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkDeviceCreateFlags flags;
    uint32_t queueCreateInfoCount;
    const VkDeviceQueueCreateInfo *pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const VkPhysicalDeviceFeatures *pEnabledFeatures;
} VkDeviceCreateInfo;
typedef struct VkBufferCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkBufferCreateFlags flags;
    VkDeviceSize size;
    VkBufferUsageFlags usage;
    VkSharingMode sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices;
} VkBufferCreateInfo;
typedef struct VkMemoryRequirements {
    VkDeviceSize size;
    VkDeviceSize alignment;
    uint32_t memoryTypeBits;
} VkMemoryRequirements;
typedef struct VkMemoryAllocateInfo {
    VkStructureType sType;
    const void *pNext;
    VkDeviceSize allocationSize;
    uint32_t memoryTypeIndex;
} VkMemoryAllocateInfo;
typedef struct VkMappedMemoryRange {
    VkStructureType sType;
    const void *pNext;
    VkDeviceMemory memory;
    VkDeviceSize offset;
    VkDeviceSize size;
} VkMappedMemoryRange;
typedef struct VkShaderModuleCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkShaderModuleCreateFlags flags;
    size_t codeSize;
    const uint32_t *pCode;
} VkShaderModuleCreateInfo;
typedef struct VkDescriptorSetLayoutBinding {
    uint32_t binding;
    VkDescriptorType descriptorType;
    uint32_t descriptorCount;
    VkShaderStageFlags stageFlags;
    const VkSampler *pImmutableSamplers;
} VkDescriptorSetLayoutBinding;
typedef struct VkDescriptorSetLayoutCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkDescriptorSetLayoutCreateFlags flags;
    uint32_t bindingCount;
    const VkDescriptorSetLayoutBinding *pBindings;
} VkDescriptorSetLayoutCreateInfo;
typedef struct VkPipelineLayoutCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkPipelineLayoutCreateFlags flags;
    uint32_t setLayoutCount;
    const VkDescriptorSetLayout *pSetLayouts;
    uint32_t pushConstantRangeCount;
    const VkPushConstantRange *pPushConstantRanges;
} VkPipelineLayoutCreateInfo;
typedef struct VkPipelineShaderStageCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkPipelineShaderStageCreateFlags flags;
    VkShaderStageFlagBits stage;
    VkShaderModule module;
    const char *pName;
    const VkSpecializationInfo *pSpecializationInfo;
} VkPipelineShaderStageCreateInfo;
typedef struct VkComputePipelineCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkPipelineCreateFlags flags;
    VkPipelineShaderStageCreateInfo stage;
    VkPipelineLayout layout;
    VkPipeline basePipelineHandle;
    int32_t basePipelineIndex;
} VkComputePipelineCreateInfo;
typedef struct VkDescriptorPoolSize {
    VkDescriptorType type;
    uint32_t descriptorCount;
} VkDescriptorPoolSize;
typedef struct VkDescriptorPoolCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkDescriptorPoolCreateFlags flags;
    uint32_t maxSets;
    uint32_t poolSizeCount;
    const VkDescriptorPoolSize *pPoolSizes;
} VkDescriptorPoolCreateInfo;
typedef struct VkDescriptorSetAllocateInfo {
    VkStructureType sType;
    const void *pNext;
    VkDescriptorPool descriptorPool;
    uint32_t descriptorSetCount;
    const VkDescriptorSetLayout *pSetLayouts;
} VkDescriptorSetAllocateInfo;
typedef struct VkDescriptorBufferInfo {
    VkBuffer buffer;
    VkDeviceSize offset;
    VkDeviceSize range;
} VkDescriptorBufferInfo;
typedef struct VkWriteDescriptorSet {
    VkStructureType sType;
    const void *pNext;
    VkDescriptorSet dstSet;
    uint32_t dstBinding;
    uint32_t dstArrayElement;
    uint32_t descriptorCount;
    VkDescriptorType descriptorType;
    const VkDescriptorImageInfo *pImageInfo;
    const VkDescriptorBufferInfo *pBufferInfo;
    const VkBufferView *pTexelBufferView;
} VkWriteDescriptorSet;
typedef struct VkCommandPoolCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkCommandPoolCreateFlags flags;
    uint32_t queueFamilyIndex;
} VkCommandPoolCreateInfo;
typedef struct VkCommandBufferAllocateInfo {
    VkStructureType sType;
    const void *pNext;
    VkCommandPool commandPool;
    VkCommandBufferLevel level;
    uint32_t commandBufferCount;
} VkCommandBufferAllocateInfo;
typedef struct VkCommandBufferBeginInfo {
    VkStructureType sType;
    const void *pNext;
    VkCommandBufferUsageFlags flags;
    const VkCommandBufferInheritanceInfo *pInheritanceInfo;
} VkCommandBufferBeginInfo;
typedef struct VkMemoryBarrier {
    VkStructureType sType;
    const void *pNext;
    VkAccessFlags srcAccessMask;
    VkAccessFlags dstAccessMask;
} VkMemoryBarrier;
typedef struct VkSubmitInfo {
    VkStructureType sType;
    const void *pNext;
    uint32_t waitSemaphoreCount;
    const VkSemaphore *pWaitSemaphores;
    const VkPipelineStageFlags *pWaitDstStageMask;
    uint32_t commandBufferCount;
    const VkCommandBuffer *pCommandBuffers;
    uint32_t signalSemaphoreCount;
    const VkSemaphore *pSignalSemaphores;
} VkSubmitInfo;
#endif

_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8, "LP64 required");
#define LAYOUT(T, S, A) _Static_assert(sizeof(T) == S && _Alignof(T) == A, #T)
#define FIELD(T, F, O) _Static_assert(offsetof(T, F) == O, #T "." #F)
LAYOUT(VkExtent3D, 12, 4);
FIELD(VkExtent3D, width, 0);
FIELD(VkExtent3D, height, 4);
FIELD(VkExtent3D, depth, 8);
LAYOUT(VkApplicationInfo, 48, 8);
FIELD(VkApplicationInfo, sType, 0);
FIELD(VkApplicationInfo, pNext, 8);
FIELD(VkApplicationInfo, pApplicationName, 16);
FIELD(VkApplicationInfo, applicationVersion, 24);
FIELD(VkApplicationInfo, pEngineName, 32);
FIELD(VkApplicationInfo, engineVersion, 40);
FIELD(VkApplicationInfo, apiVersion, 44);
LAYOUT(VkInstanceCreateInfo, 64, 8);
FIELD(VkInstanceCreateInfo, sType, 0);
FIELD(VkInstanceCreateInfo, pNext, 8);
FIELD(VkInstanceCreateInfo, flags, 16);
FIELD(VkInstanceCreateInfo, pApplicationInfo, 24);
FIELD(VkInstanceCreateInfo, enabledLayerCount, 32);
FIELD(VkInstanceCreateInfo, ppEnabledLayerNames, 40);
FIELD(VkInstanceCreateInfo, enabledExtensionCount, 48);
FIELD(VkInstanceCreateInfo, ppEnabledExtensionNames, 56);
LAYOUT(VkPhysicalDeviceFeatures, 220, 4);
FIELD(VkPhysicalDeviceFeatures, robustBufferAccess, 0);
FIELD(VkPhysicalDeviceFeatures, fullDrawIndexUint32, 4);
FIELD(VkPhysicalDeviceFeatures, imageCubeArray, 8);
FIELD(VkPhysicalDeviceFeatures, independentBlend, 12);
FIELD(VkPhysicalDeviceFeatures, geometryShader, 16);
FIELD(VkPhysicalDeviceFeatures, tessellationShader, 20);
FIELD(VkPhysicalDeviceFeatures, sampleRateShading, 24);
FIELD(VkPhysicalDeviceFeatures, dualSrcBlend, 28);
FIELD(VkPhysicalDeviceFeatures, logicOp, 32);
FIELD(VkPhysicalDeviceFeatures, multiDrawIndirect, 36);
FIELD(VkPhysicalDeviceFeatures, drawIndirectFirstInstance, 40);
FIELD(VkPhysicalDeviceFeatures, depthClamp, 44);
FIELD(VkPhysicalDeviceFeatures, depthBiasClamp, 48);
FIELD(VkPhysicalDeviceFeatures, fillModeNonSolid, 52);
FIELD(VkPhysicalDeviceFeatures, depthBounds, 56);
FIELD(VkPhysicalDeviceFeatures, wideLines, 60);
FIELD(VkPhysicalDeviceFeatures, largePoints, 64);
FIELD(VkPhysicalDeviceFeatures, alphaToOne, 68);
FIELD(VkPhysicalDeviceFeatures, multiViewport, 72);
FIELD(VkPhysicalDeviceFeatures, samplerAnisotropy, 76);
FIELD(VkPhysicalDeviceFeatures, textureCompressionETC2, 80);
FIELD(VkPhysicalDeviceFeatures, textureCompressionASTC_LDR, 84);
FIELD(VkPhysicalDeviceFeatures, textureCompressionBC, 88);
FIELD(VkPhysicalDeviceFeatures, occlusionQueryPrecise, 92);
FIELD(VkPhysicalDeviceFeatures, pipelineStatisticsQuery, 96);
FIELD(VkPhysicalDeviceFeatures, vertexPipelineStoresAndAtomics, 100);
FIELD(VkPhysicalDeviceFeatures, fragmentStoresAndAtomics, 104);
FIELD(VkPhysicalDeviceFeatures, shaderTessellationAndGeometryPointSize, 108);
FIELD(VkPhysicalDeviceFeatures, shaderImageGatherExtended, 112);
FIELD(VkPhysicalDeviceFeatures, shaderStorageImageExtendedFormats, 116);
FIELD(VkPhysicalDeviceFeatures, shaderStorageImageMultisample, 120);
FIELD(VkPhysicalDeviceFeatures, shaderStorageImageReadWithoutFormat, 124);
FIELD(VkPhysicalDeviceFeatures, shaderStorageImageWriteWithoutFormat, 128);
FIELD(VkPhysicalDeviceFeatures, shaderUniformBufferArrayDynamicIndexing, 132);
FIELD(VkPhysicalDeviceFeatures, shaderSampledImageArrayDynamicIndexing, 136);
FIELD(VkPhysicalDeviceFeatures, shaderStorageBufferArrayDynamicIndexing, 140);
FIELD(VkPhysicalDeviceFeatures, shaderStorageImageArrayDynamicIndexing, 144);
FIELD(VkPhysicalDeviceFeatures, shaderClipDistance, 148);
FIELD(VkPhysicalDeviceFeatures, shaderCullDistance, 152);
FIELD(VkPhysicalDeviceFeatures, shaderFloat64, 156);
FIELD(VkPhysicalDeviceFeatures, shaderInt64, 160);
FIELD(VkPhysicalDeviceFeatures, shaderInt16, 164);
FIELD(VkPhysicalDeviceFeatures, shaderResourceResidency, 168);
FIELD(VkPhysicalDeviceFeatures, shaderResourceMinLod, 172);
FIELD(VkPhysicalDeviceFeatures, sparseBinding, 176);
FIELD(VkPhysicalDeviceFeatures, sparseResidencyBuffer, 180);
FIELD(VkPhysicalDeviceFeatures, sparseResidencyImage2D, 184);
FIELD(VkPhysicalDeviceFeatures, sparseResidencyImage3D, 188);
FIELD(VkPhysicalDeviceFeatures, sparseResidency2Samples, 192);
FIELD(VkPhysicalDeviceFeatures, sparseResidency4Samples, 196);
FIELD(VkPhysicalDeviceFeatures, sparseResidency8Samples, 200);
FIELD(VkPhysicalDeviceFeatures, sparseResidency16Samples, 204);
FIELD(VkPhysicalDeviceFeatures, sparseResidencyAliased, 208);
FIELD(VkPhysicalDeviceFeatures, variableMultisampleRate, 212);
FIELD(VkPhysicalDeviceFeatures, inheritedQueries, 216);
LAYOUT(VkPhysicalDeviceFeatures2, 240, 8);
FIELD(VkPhysicalDeviceFeatures2, sType, 0);
FIELD(VkPhysicalDeviceFeatures2, pNext, 8);
FIELD(VkPhysicalDeviceFeatures2, features, 16);
LAYOUT(VkPhysicalDeviceVulkan12Features, 208, 8);
FIELD(VkPhysicalDeviceVulkan12Features, sType, 0);
FIELD(VkPhysicalDeviceVulkan12Features, pNext, 8);
FIELD(VkPhysicalDeviceVulkan12Features, samplerMirrorClampToEdge, 16);
FIELD(VkPhysicalDeviceVulkan12Features, drawIndirectCount, 20);
FIELD(VkPhysicalDeviceVulkan12Features, storageBuffer8BitAccess, 24);
FIELD(VkPhysicalDeviceVulkan12Features, uniformAndStorageBuffer8BitAccess, 28);
FIELD(VkPhysicalDeviceVulkan12Features, storagePushConstant8, 32);
FIELD(VkPhysicalDeviceVulkan12Features, shaderBufferInt64Atomics, 36);
FIELD(VkPhysicalDeviceVulkan12Features, shaderSharedInt64Atomics, 40);
FIELD(VkPhysicalDeviceVulkan12Features, shaderFloat16, 44);
FIELD(VkPhysicalDeviceVulkan12Features, shaderInt8, 48);
FIELD(VkPhysicalDeviceVulkan12Features, descriptorIndexing, 52);
FIELD(VkPhysicalDeviceVulkan12Features, shaderInputAttachmentArrayDynamicIndexing, 56);
FIELD(VkPhysicalDeviceVulkan12Features, shaderUniformTexelBufferArrayDynamicIndexing, 60);
FIELD(VkPhysicalDeviceVulkan12Features, shaderStorageTexelBufferArrayDynamicIndexing, 64);
FIELD(VkPhysicalDeviceVulkan12Features, shaderUniformBufferArrayNonUniformIndexing, 68);
FIELD(VkPhysicalDeviceVulkan12Features, shaderSampledImageArrayNonUniformIndexing, 72);
FIELD(VkPhysicalDeviceVulkan12Features, shaderStorageBufferArrayNonUniformIndexing, 76);
FIELD(VkPhysicalDeviceVulkan12Features, shaderStorageImageArrayNonUniformIndexing, 80);
FIELD(VkPhysicalDeviceVulkan12Features, shaderInputAttachmentArrayNonUniformIndexing, 84);
FIELD(VkPhysicalDeviceVulkan12Features, shaderUniformTexelBufferArrayNonUniformIndexing, 88);
FIELD(VkPhysicalDeviceVulkan12Features, shaderStorageTexelBufferArrayNonUniformIndexing, 92);
FIELD(VkPhysicalDeviceVulkan12Features, descriptorBindingUniformBufferUpdateAfterBind, 96);
FIELD(VkPhysicalDeviceVulkan12Features, descriptorBindingSampledImageUpdateAfterBind, 100);
FIELD(VkPhysicalDeviceVulkan12Features, descriptorBindingStorageImageUpdateAfterBind, 104);
FIELD(VkPhysicalDeviceVulkan12Features, descriptorBindingStorageBufferUpdateAfterBind, 108);
FIELD(VkPhysicalDeviceVulkan12Features, descriptorBindingUniformTexelBufferUpdateAfterBind, 112);
FIELD(VkPhysicalDeviceVulkan12Features, descriptorBindingStorageTexelBufferUpdateAfterBind, 116);
FIELD(VkPhysicalDeviceVulkan12Features, descriptorBindingUpdateUnusedWhilePending, 120);
FIELD(VkPhysicalDeviceVulkan12Features, descriptorBindingPartiallyBound, 124);
FIELD(VkPhysicalDeviceVulkan12Features, descriptorBindingVariableDescriptorCount, 128);
FIELD(VkPhysicalDeviceVulkan12Features, runtimeDescriptorArray, 132);
FIELD(VkPhysicalDeviceVulkan12Features, samplerFilterMinmax, 136);
FIELD(VkPhysicalDeviceVulkan12Features, scalarBlockLayout, 140);
FIELD(VkPhysicalDeviceVulkan12Features, imagelessFramebuffer, 144);
FIELD(VkPhysicalDeviceVulkan12Features, uniformBufferStandardLayout, 148);
FIELD(VkPhysicalDeviceVulkan12Features, shaderSubgroupExtendedTypes, 152);
FIELD(VkPhysicalDeviceVulkan12Features, separateDepthStencilLayouts, 156);
FIELD(VkPhysicalDeviceVulkan12Features, hostQueryReset, 160);
FIELD(VkPhysicalDeviceVulkan12Features, timelineSemaphore, 164);
FIELD(VkPhysicalDeviceVulkan12Features, bufferDeviceAddress, 168);
FIELD(VkPhysicalDeviceVulkan12Features, bufferDeviceAddressCaptureReplay, 172);
FIELD(VkPhysicalDeviceVulkan12Features, bufferDeviceAddressMultiDevice, 176);
FIELD(VkPhysicalDeviceVulkan12Features, vulkanMemoryModel, 180);
FIELD(VkPhysicalDeviceVulkan12Features, vulkanMemoryModelDeviceScope, 184);
FIELD(VkPhysicalDeviceVulkan12Features, vulkanMemoryModelAvailabilityVisibilityChains, 188);
FIELD(VkPhysicalDeviceVulkan12Features, shaderOutputViewportIndex, 192);
FIELD(VkPhysicalDeviceVulkan12Features, shaderOutputLayer, 196);
FIELD(VkPhysicalDeviceVulkan12Features, subgroupBroadcastDynamicId, 200);
LAYOUT(VkPhysicalDeviceLimits, 504, 8);
FIELD(VkPhysicalDeviceLimits, maxImageDimension1D, 0);
FIELD(VkPhysicalDeviceLimits, maxImageDimension2D, 4);
FIELD(VkPhysicalDeviceLimits, maxImageDimension3D, 8);
FIELD(VkPhysicalDeviceLimits, maxImageDimensionCube, 12);
FIELD(VkPhysicalDeviceLimits, maxImageArrayLayers, 16);
FIELD(VkPhysicalDeviceLimits, maxTexelBufferElements, 20);
FIELD(VkPhysicalDeviceLimits, maxUniformBufferRange, 24);
FIELD(VkPhysicalDeviceLimits, maxStorageBufferRange, 28);
FIELD(VkPhysicalDeviceLimits, maxPushConstantsSize, 32);
FIELD(VkPhysicalDeviceLimits, maxMemoryAllocationCount, 36);
FIELD(VkPhysicalDeviceLimits, maxSamplerAllocationCount, 40);
FIELD(VkPhysicalDeviceLimits, bufferImageGranularity, 48);
FIELD(VkPhysicalDeviceLimits, sparseAddressSpaceSize, 56);
FIELD(VkPhysicalDeviceLimits, maxBoundDescriptorSets, 64);
FIELD(VkPhysicalDeviceLimits, maxPerStageDescriptorSamplers, 68);
FIELD(VkPhysicalDeviceLimits, maxPerStageDescriptorUniformBuffers, 72);
FIELD(VkPhysicalDeviceLimits, maxPerStageDescriptorStorageBuffers, 76);
FIELD(VkPhysicalDeviceLimits, maxPerStageDescriptorSampledImages, 80);
FIELD(VkPhysicalDeviceLimits, maxPerStageDescriptorStorageImages, 84);
FIELD(VkPhysicalDeviceLimits, maxPerStageDescriptorInputAttachments, 88);
FIELD(VkPhysicalDeviceLimits, maxPerStageResources, 92);
FIELD(VkPhysicalDeviceLimits, maxDescriptorSetSamplers, 96);
FIELD(VkPhysicalDeviceLimits, maxDescriptorSetUniformBuffers, 100);
FIELD(VkPhysicalDeviceLimits, maxDescriptorSetUniformBuffersDynamic, 104);
FIELD(VkPhysicalDeviceLimits, maxDescriptorSetStorageBuffers, 108);
FIELD(VkPhysicalDeviceLimits, maxDescriptorSetStorageBuffersDynamic, 112);
FIELD(VkPhysicalDeviceLimits, maxDescriptorSetSampledImages, 116);
FIELD(VkPhysicalDeviceLimits, maxDescriptorSetStorageImages, 120);
FIELD(VkPhysicalDeviceLimits, maxDescriptorSetInputAttachments, 124);
FIELD(VkPhysicalDeviceLimits, maxVertexInputAttributes, 128);
FIELD(VkPhysicalDeviceLimits, maxVertexInputBindings, 132);
FIELD(VkPhysicalDeviceLimits, maxVertexInputAttributeOffset, 136);
FIELD(VkPhysicalDeviceLimits, maxVertexInputBindingStride, 140);
FIELD(VkPhysicalDeviceLimits, maxVertexOutputComponents, 144);
FIELD(VkPhysicalDeviceLimits, maxTessellationGenerationLevel, 148);
FIELD(VkPhysicalDeviceLimits, maxTessellationPatchSize, 152);
FIELD(VkPhysicalDeviceLimits, maxTessellationControlPerVertexInputComponents, 156);
FIELD(VkPhysicalDeviceLimits, maxTessellationControlPerVertexOutputComponents, 160);
FIELD(VkPhysicalDeviceLimits, maxTessellationControlPerPatchOutputComponents, 164);
FIELD(VkPhysicalDeviceLimits, maxTessellationControlTotalOutputComponents, 168);
FIELD(VkPhysicalDeviceLimits, maxTessellationEvaluationInputComponents, 172);
FIELD(VkPhysicalDeviceLimits, maxTessellationEvaluationOutputComponents, 176);
FIELD(VkPhysicalDeviceLimits, maxGeometryShaderInvocations, 180);
FIELD(VkPhysicalDeviceLimits, maxGeometryInputComponents, 184);
FIELD(VkPhysicalDeviceLimits, maxGeometryOutputComponents, 188);
FIELD(VkPhysicalDeviceLimits, maxGeometryOutputVertices, 192);
FIELD(VkPhysicalDeviceLimits, maxGeometryTotalOutputComponents, 196);
FIELD(VkPhysicalDeviceLimits, maxFragmentInputComponents, 200);
FIELD(VkPhysicalDeviceLimits, maxFragmentOutputAttachments, 204);
FIELD(VkPhysicalDeviceLimits, maxFragmentDualSrcAttachments, 208);
FIELD(VkPhysicalDeviceLimits, maxFragmentCombinedOutputResources, 212);
FIELD(VkPhysicalDeviceLimits, maxComputeSharedMemorySize, 216);
FIELD(VkPhysicalDeviceLimits, maxComputeWorkGroupCount, 220);
FIELD(VkPhysicalDeviceLimits, maxComputeWorkGroupInvocations, 232);
FIELD(VkPhysicalDeviceLimits, maxComputeWorkGroupSize, 236);
FIELD(VkPhysicalDeviceLimits, subPixelPrecisionBits, 248);
FIELD(VkPhysicalDeviceLimits, subTexelPrecisionBits, 252);
FIELD(VkPhysicalDeviceLimits, mipmapPrecisionBits, 256);
FIELD(VkPhysicalDeviceLimits, maxDrawIndexedIndexValue, 260);
FIELD(VkPhysicalDeviceLimits, maxDrawIndirectCount, 264);
FIELD(VkPhysicalDeviceLimits, maxSamplerLodBias, 268);
FIELD(VkPhysicalDeviceLimits, maxSamplerAnisotropy, 272);
FIELD(VkPhysicalDeviceLimits, maxViewports, 276);
FIELD(VkPhysicalDeviceLimits, maxViewportDimensions, 280);
FIELD(VkPhysicalDeviceLimits, viewportBoundsRange, 288);
FIELD(VkPhysicalDeviceLimits, viewportSubPixelBits, 296);
FIELD(VkPhysicalDeviceLimits, minMemoryMapAlignment, 304);
FIELD(VkPhysicalDeviceLimits, minTexelBufferOffsetAlignment, 312);
FIELD(VkPhysicalDeviceLimits, minUniformBufferOffsetAlignment, 320);
FIELD(VkPhysicalDeviceLimits, minStorageBufferOffsetAlignment, 328);
FIELD(VkPhysicalDeviceLimits, minTexelOffset, 336);
FIELD(VkPhysicalDeviceLimits, maxTexelOffset, 340);
FIELD(VkPhysicalDeviceLimits, minTexelGatherOffset, 344);
FIELD(VkPhysicalDeviceLimits, maxTexelGatherOffset, 348);
FIELD(VkPhysicalDeviceLimits, minInterpolationOffset, 352);
FIELD(VkPhysicalDeviceLimits, maxInterpolationOffset, 356);
FIELD(VkPhysicalDeviceLimits, subPixelInterpolationOffsetBits, 360);
FIELD(VkPhysicalDeviceLimits, maxFramebufferWidth, 364);
FIELD(VkPhysicalDeviceLimits, maxFramebufferHeight, 368);
FIELD(VkPhysicalDeviceLimits, maxFramebufferLayers, 372);
FIELD(VkPhysicalDeviceLimits, framebufferColorSampleCounts, 376);
FIELD(VkPhysicalDeviceLimits, framebufferDepthSampleCounts, 380);
FIELD(VkPhysicalDeviceLimits, framebufferStencilSampleCounts, 384);
FIELD(VkPhysicalDeviceLimits, framebufferNoAttachmentsSampleCounts, 388);
FIELD(VkPhysicalDeviceLimits, maxColorAttachments, 392);
FIELD(VkPhysicalDeviceLimits, sampledImageColorSampleCounts, 396);
FIELD(VkPhysicalDeviceLimits, sampledImageIntegerSampleCounts, 400);
FIELD(VkPhysicalDeviceLimits, sampledImageDepthSampleCounts, 404);
FIELD(VkPhysicalDeviceLimits, sampledImageStencilSampleCounts, 408);
FIELD(VkPhysicalDeviceLimits, storageImageSampleCounts, 412);
FIELD(VkPhysicalDeviceLimits, maxSampleMaskWords, 416);
FIELD(VkPhysicalDeviceLimits, timestampComputeAndGraphics, 420);
FIELD(VkPhysicalDeviceLimits, timestampPeriod, 424);
FIELD(VkPhysicalDeviceLimits, maxClipDistances, 428);
FIELD(VkPhysicalDeviceLimits, maxCullDistances, 432);
FIELD(VkPhysicalDeviceLimits, maxCombinedClipAndCullDistances, 436);
FIELD(VkPhysicalDeviceLimits, discreteQueuePriorities, 440);
FIELD(VkPhysicalDeviceLimits, pointSizeRange, 444);
FIELD(VkPhysicalDeviceLimits, lineWidthRange, 452);
FIELD(VkPhysicalDeviceLimits, pointSizeGranularity, 460);
FIELD(VkPhysicalDeviceLimits, lineWidthGranularity, 464);
FIELD(VkPhysicalDeviceLimits, strictLines, 468);
FIELD(VkPhysicalDeviceLimits, standardSampleLocations, 472);
FIELD(VkPhysicalDeviceLimits, optimalBufferCopyOffsetAlignment, 480);
FIELD(VkPhysicalDeviceLimits, optimalBufferCopyRowPitchAlignment, 488);
FIELD(VkPhysicalDeviceLimits, nonCoherentAtomSize, 496);
LAYOUT(VkPhysicalDeviceSparseProperties, 20, 4);
FIELD(VkPhysicalDeviceSparseProperties, residencyStandard2DBlockShape, 0);
FIELD(VkPhysicalDeviceSparseProperties, residencyStandard2DMultisampleBlockShape, 4);
FIELD(VkPhysicalDeviceSparseProperties, residencyStandard3DBlockShape, 8);
FIELD(VkPhysicalDeviceSparseProperties, residencyAlignedMipSize, 12);
FIELD(VkPhysicalDeviceSparseProperties, residencyNonResidentStrict, 16);
LAYOUT(VkPhysicalDeviceProperties, 824, 8);
FIELD(VkPhysicalDeviceProperties, apiVersion, 0);
FIELD(VkPhysicalDeviceProperties, driverVersion, 4);
FIELD(VkPhysicalDeviceProperties, vendorID, 8);
FIELD(VkPhysicalDeviceProperties, deviceID, 12);
FIELD(VkPhysicalDeviceProperties, deviceType, 16);
FIELD(VkPhysicalDeviceProperties, deviceName, 20);
FIELD(VkPhysicalDeviceProperties, pipelineCacheUUID, 276);
FIELD(VkPhysicalDeviceProperties, limits, 296);
FIELD(VkPhysicalDeviceProperties, sparseProperties, 800);
LAYOUT(VkMemoryType, 8, 4);
FIELD(VkMemoryType, propertyFlags, 0);
FIELD(VkMemoryType, heapIndex, 4);
LAYOUT(VkMemoryHeap, 16, 8);
FIELD(VkMemoryHeap, size, 0);
FIELD(VkMemoryHeap, flags, 8);
LAYOUT(VkPhysicalDeviceMemoryProperties, 520, 8);
FIELD(VkPhysicalDeviceMemoryProperties, memoryTypeCount, 0);
FIELD(VkPhysicalDeviceMemoryProperties, memoryTypes, 4);
FIELD(VkPhysicalDeviceMemoryProperties, memoryHeapCount, 260);
FIELD(VkPhysicalDeviceMemoryProperties, memoryHeaps, 264);
LAYOUT(VkQueueFamilyProperties, 24, 4);
FIELD(VkQueueFamilyProperties, queueFlags, 0);
FIELD(VkQueueFamilyProperties, queueCount, 4);
FIELD(VkQueueFamilyProperties, timestampValidBits, 8);
FIELD(VkQueueFamilyProperties, minImageTransferGranularity, 12);
LAYOUT(VkDeviceQueueCreateInfo, 40, 8);
FIELD(VkDeviceQueueCreateInfo, sType, 0);
FIELD(VkDeviceQueueCreateInfo, pNext, 8);
FIELD(VkDeviceQueueCreateInfo, flags, 16);
FIELD(VkDeviceQueueCreateInfo, queueFamilyIndex, 20);
FIELD(VkDeviceQueueCreateInfo, queueCount, 24);
FIELD(VkDeviceQueueCreateInfo, pQueuePriorities, 32);
LAYOUT(VkDeviceCreateInfo, 72, 8);
FIELD(VkDeviceCreateInfo, sType, 0);
FIELD(VkDeviceCreateInfo, pNext, 8);
FIELD(VkDeviceCreateInfo, flags, 16);
FIELD(VkDeviceCreateInfo, queueCreateInfoCount, 20);
FIELD(VkDeviceCreateInfo, pQueueCreateInfos, 24);
FIELD(VkDeviceCreateInfo, enabledLayerCount, 32);
FIELD(VkDeviceCreateInfo, ppEnabledLayerNames, 40);
FIELD(VkDeviceCreateInfo, enabledExtensionCount, 48);
FIELD(VkDeviceCreateInfo, ppEnabledExtensionNames, 56);
FIELD(VkDeviceCreateInfo, pEnabledFeatures, 64);
LAYOUT(VkBufferCreateInfo, 56, 8);
FIELD(VkBufferCreateInfo, sType, 0);
FIELD(VkBufferCreateInfo, pNext, 8);
FIELD(VkBufferCreateInfo, flags, 16);
FIELD(VkBufferCreateInfo, size, 24);
FIELD(VkBufferCreateInfo, usage, 32);
FIELD(VkBufferCreateInfo, sharingMode, 36);
FIELD(VkBufferCreateInfo, queueFamilyIndexCount, 40);
FIELD(VkBufferCreateInfo, pQueueFamilyIndices, 48);
LAYOUT(VkMemoryRequirements, 24, 8);
FIELD(VkMemoryRequirements, size, 0);
FIELD(VkMemoryRequirements, alignment, 8);
FIELD(VkMemoryRequirements, memoryTypeBits, 16);
LAYOUT(VkMemoryAllocateInfo, 32, 8);
FIELD(VkMemoryAllocateInfo, sType, 0);
FIELD(VkMemoryAllocateInfo, pNext, 8);
FIELD(VkMemoryAllocateInfo, allocationSize, 16);
FIELD(VkMemoryAllocateInfo, memoryTypeIndex, 24);
LAYOUT(VkMappedMemoryRange, 40, 8);
FIELD(VkMappedMemoryRange, sType, 0);
FIELD(VkMappedMemoryRange, pNext, 8);
FIELD(VkMappedMemoryRange, memory, 16);
FIELD(VkMappedMemoryRange, offset, 24);
FIELD(VkMappedMemoryRange, size, 32);
LAYOUT(VkShaderModuleCreateInfo, 40, 8);
FIELD(VkShaderModuleCreateInfo, sType, 0);
FIELD(VkShaderModuleCreateInfo, pNext, 8);
FIELD(VkShaderModuleCreateInfo, flags, 16);
FIELD(VkShaderModuleCreateInfo, codeSize, 24);
FIELD(VkShaderModuleCreateInfo, pCode, 32);
LAYOUT(VkDescriptorSetLayoutBinding, 24, 8);
FIELD(VkDescriptorSetLayoutBinding, binding, 0);
FIELD(VkDescriptorSetLayoutBinding, descriptorType, 4);
FIELD(VkDescriptorSetLayoutBinding, descriptorCount, 8);
FIELD(VkDescriptorSetLayoutBinding, stageFlags, 12);
FIELD(VkDescriptorSetLayoutBinding, pImmutableSamplers, 16);
LAYOUT(VkDescriptorSetLayoutCreateInfo, 32, 8);
FIELD(VkDescriptorSetLayoutCreateInfo, sType, 0);
FIELD(VkDescriptorSetLayoutCreateInfo, pNext, 8);
FIELD(VkDescriptorSetLayoutCreateInfo, flags, 16);
FIELD(VkDescriptorSetLayoutCreateInfo, bindingCount, 20);
FIELD(VkDescriptorSetLayoutCreateInfo, pBindings, 24);
LAYOUT(VkPipelineLayoutCreateInfo, 48, 8);
FIELD(VkPipelineLayoutCreateInfo, sType, 0);
FIELD(VkPipelineLayoutCreateInfo, pNext, 8);
FIELD(VkPipelineLayoutCreateInfo, flags, 16);
FIELD(VkPipelineLayoutCreateInfo, setLayoutCount, 20);
FIELD(VkPipelineLayoutCreateInfo, pSetLayouts, 24);
FIELD(VkPipelineLayoutCreateInfo, pushConstantRangeCount, 32);
FIELD(VkPipelineLayoutCreateInfo, pPushConstantRanges, 40);
LAYOUT(VkPipelineShaderStageCreateInfo, 48, 8);
FIELD(VkPipelineShaderStageCreateInfo, sType, 0);
FIELD(VkPipelineShaderStageCreateInfo, pNext, 8);
FIELD(VkPipelineShaderStageCreateInfo, flags, 16);
FIELD(VkPipelineShaderStageCreateInfo, stage, 20);
FIELD(VkPipelineShaderStageCreateInfo, module, 24);
FIELD(VkPipelineShaderStageCreateInfo, pName, 32);
FIELD(VkPipelineShaderStageCreateInfo, pSpecializationInfo, 40);
LAYOUT(VkComputePipelineCreateInfo, 96, 8);
FIELD(VkComputePipelineCreateInfo, sType, 0);
FIELD(VkComputePipelineCreateInfo, pNext, 8);
FIELD(VkComputePipelineCreateInfo, flags, 16);
FIELD(VkComputePipelineCreateInfo, stage, 24);
FIELD(VkComputePipelineCreateInfo, layout, 72);
FIELD(VkComputePipelineCreateInfo, basePipelineHandle, 80);
FIELD(VkComputePipelineCreateInfo, basePipelineIndex, 88);
LAYOUT(VkDescriptorPoolSize, 8, 4);
FIELD(VkDescriptorPoolSize, type, 0);
FIELD(VkDescriptorPoolSize, descriptorCount, 4);
LAYOUT(VkDescriptorPoolCreateInfo, 40, 8);
FIELD(VkDescriptorPoolCreateInfo, sType, 0);
FIELD(VkDescriptorPoolCreateInfo, pNext, 8);
FIELD(VkDescriptorPoolCreateInfo, flags, 16);
FIELD(VkDescriptorPoolCreateInfo, maxSets, 20);
FIELD(VkDescriptorPoolCreateInfo, poolSizeCount, 24);
FIELD(VkDescriptorPoolCreateInfo, pPoolSizes, 32);
LAYOUT(VkDescriptorSetAllocateInfo, 40, 8);
FIELD(VkDescriptorSetAllocateInfo, sType, 0);
FIELD(VkDescriptorSetAllocateInfo, pNext, 8);
FIELD(VkDescriptorSetAllocateInfo, descriptorPool, 16);
FIELD(VkDescriptorSetAllocateInfo, descriptorSetCount, 24);
FIELD(VkDescriptorSetAllocateInfo, pSetLayouts, 32);
LAYOUT(VkDescriptorBufferInfo, 24, 8);
FIELD(VkDescriptorBufferInfo, buffer, 0);
FIELD(VkDescriptorBufferInfo, offset, 8);
FIELD(VkDescriptorBufferInfo, range, 16);
LAYOUT(VkWriteDescriptorSet, 64, 8);
FIELD(VkWriteDescriptorSet, sType, 0);
FIELD(VkWriteDescriptorSet, pNext, 8);
FIELD(VkWriteDescriptorSet, dstSet, 16);
FIELD(VkWriteDescriptorSet, dstBinding, 24);
FIELD(VkWriteDescriptorSet, dstArrayElement, 28);
FIELD(VkWriteDescriptorSet, descriptorCount, 32);
FIELD(VkWriteDescriptorSet, descriptorType, 36);
FIELD(VkWriteDescriptorSet, pImageInfo, 40);
FIELD(VkWriteDescriptorSet, pBufferInfo, 48);
FIELD(VkWriteDescriptorSet, pTexelBufferView, 56);
LAYOUT(VkCommandPoolCreateInfo, 24, 8);
FIELD(VkCommandPoolCreateInfo, sType, 0);
FIELD(VkCommandPoolCreateInfo, pNext, 8);
FIELD(VkCommandPoolCreateInfo, flags, 16);
FIELD(VkCommandPoolCreateInfo, queueFamilyIndex, 20);
LAYOUT(VkCommandBufferAllocateInfo, 32, 8);
FIELD(VkCommandBufferAllocateInfo, sType, 0);
FIELD(VkCommandBufferAllocateInfo, pNext, 8);
FIELD(VkCommandBufferAllocateInfo, commandPool, 16);
FIELD(VkCommandBufferAllocateInfo, level, 24);
FIELD(VkCommandBufferAllocateInfo, commandBufferCount, 28);
LAYOUT(VkCommandBufferBeginInfo, 32, 8);
FIELD(VkCommandBufferBeginInfo, sType, 0);
FIELD(VkCommandBufferBeginInfo, pNext, 8);
FIELD(VkCommandBufferBeginInfo, flags, 16);
FIELD(VkCommandBufferBeginInfo, pInheritanceInfo, 24);
LAYOUT(VkMemoryBarrier, 24, 8);
FIELD(VkMemoryBarrier, sType, 0);
FIELD(VkMemoryBarrier, pNext, 8);
FIELD(VkMemoryBarrier, srcAccessMask, 16);
FIELD(VkMemoryBarrier, dstAccessMask, 20);
LAYOUT(VkSubmitInfo, 72, 8);
FIELD(VkSubmitInfo, sType, 0);
FIELD(VkSubmitInfo, pNext, 8);
FIELD(VkSubmitInfo, waitSemaphoreCount, 16);
FIELD(VkSubmitInfo, pWaitSemaphores, 24);
FIELD(VkSubmitInfo, pWaitDstStageMask, 32);
FIELD(VkSubmitInfo, commandBufferCount, 40);
FIELD(VkSubmitInfo, pCommandBuffers, 48);
FIELD(VkSubmitInfo, signalSemaphoreCount, 56);
FIELD(VkSubmitInfo, pSignalSemaphores, 64);
#undef FIELD
#undef LAYOUT
#define VK_API(X)                                                                                  \
    X(VkResult, vkCreateInstance, const VkInstanceCreateInfo *pCreateInfo,                         \
      const VkAllocationCallbacks *pAllocator, VkInstance *pInstance)                              \
    X(void, vkDestroyInstance, VkInstance instance, const VkAllocationCallbacks *pAllocator)       \
    X(VkResult, vkEnumeratePhysicalDevices, VkInstance instance, uint32_t *pPhysicalDeviceCount,   \
      VkPhysicalDevice *pPhysicalDevices)                                                          \
    X(void, vkGetPhysicalDeviceProperties, VkPhysicalDevice physicalDevice,                        \
      VkPhysicalDeviceProperties *pProperties)                                                     \
    X(void, vkGetPhysicalDeviceFeatures2, VkPhysicalDevice physicalDevice,                         \
      VkPhysicalDeviceFeatures2 *pFeatures)                                                        \
    X(void, vkGetPhysicalDeviceQueueFamilyProperties, VkPhysicalDevice physicalDevice,             \
      uint32_t *pQueueFamilyPropertyCount, VkQueueFamilyProperties *pQueueFamilyProperties)        \
    X(void, vkGetPhysicalDeviceMemoryProperties, VkPhysicalDevice physicalDevice,                  \
      VkPhysicalDeviceMemoryProperties *pMemoryProperties)                                         \
    X(VkResult, vkCreateDevice, VkPhysicalDevice physicalDevice,                                   \
      const VkDeviceCreateInfo *pCreateInfo, const VkAllocationCallbacks *pAllocator,              \
      VkDevice *pDevice)                                                                           \
    X(void, vkDestroyDevice, VkDevice device, const VkAllocationCallbacks *pAllocator)             \
    X(void, vkGetDeviceQueue, VkDevice device, uint32_t queueFamilyIndex, uint32_t queueIndex,     \
      VkQueue *pQueue)                                                                             \
    X(VkResult, vkCreateBuffer, VkDevice device, const VkBufferCreateInfo *pCreateInfo,            \
      const VkAllocationCallbacks *pAllocator, VkBuffer *pBuffer)                                  \
    X(void, vkDestroyBuffer, VkDevice device, VkBuffer buffer,                                     \
      const VkAllocationCallbacks *pAllocator)                                                     \
    X(void, vkGetBufferMemoryRequirements, VkDevice device, VkBuffer buffer,                       \
      VkMemoryRequirements *pMemoryRequirements)                                                   \
    X(VkResult, vkAllocateMemory, VkDevice device, const VkMemoryAllocateInfo *pAllocateInfo,      \
      const VkAllocationCallbacks *pAllocator, VkDeviceMemory *pMemory)                            \
    X(void, vkFreeMemory, VkDevice device, VkDeviceMemory memory,                                  \
      const VkAllocationCallbacks *pAllocator)                                                     \
    X(VkResult, vkBindBufferMemory, VkDevice device, VkBuffer buffer, VkDeviceMemory memory,       \
      VkDeviceSize memoryOffset)                                                                   \
    X(VkResult, vkMapMemory, VkDevice device, VkDeviceMemory memory, VkDeviceSize offset,          \
      VkDeviceSize size, VkMemoryMapFlags flags, void **ppData)                                    \
    X(void, vkUnmapMemory, VkDevice device, VkDeviceMemory memory)                                 \
    X(VkResult, vkFlushMappedMemoryRanges, VkDevice device, uint32_t memoryRangeCount,             \
      const VkMappedMemoryRange *pMemoryRanges)                                                    \
    X(VkResult, vkInvalidateMappedMemoryRanges, VkDevice device, uint32_t memoryRangeCount,        \
      const VkMappedMemoryRange *pMemoryRanges)                                                    \
    X(VkResult, vkCreateShaderModule, VkDevice device,                                             \
      const VkShaderModuleCreateInfo *pCreateInfo, const VkAllocationCallbacks *pAllocator,        \
      VkShaderModule *pShaderModule)                                                               \
    X(void, vkDestroyShaderModule, VkDevice device, VkShaderModule shaderModule,                   \
      const VkAllocationCallbacks *pAllocator)                                                     \
    X(VkResult, vkCreateDescriptorSetLayout, VkDevice device,                                      \
      const VkDescriptorSetLayoutCreateInfo *pCreateInfo, const VkAllocationCallbacks *pAllocator, \
      VkDescriptorSetLayout *pSetLayout)                                                           \
    X(void, vkDestroyDescriptorSetLayout, VkDevice device,                                         \
      VkDescriptorSetLayout descriptorSetLayout, const VkAllocationCallbacks *pAllocator)          \
    X(VkResult, vkCreatePipelineLayout, VkDevice device,                                           \
      const VkPipelineLayoutCreateInfo *pCreateInfo, const VkAllocationCallbacks *pAllocator,      \
      VkPipelineLayout *pPipelineLayout)                                                           \
    X(void, vkDestroyPipelineLayout, VkDevice device, VkPipelineLayout pipelineLayout,             \
      const VkAllocationCallbacks *pAllocator)                                                     \
    X(VkResult, vkCreateComputePipelines, VkDevice device, VkPipelineCache pipelineCache,          \
      uint32_t createInfoCount, const VkComputePipelineCreateInfo *pCreateInfos,                   \
      const VkAllocationCallbacks *pAllocator, VkPipeline *pPipelines)                             \
    X(void, vkDestroyPipeline, VkDevice device, VkPipeline pipeline,                               \
      const VkAllocationCallbacks *pAllocator)                                                     \
    X(VkResult, vkCreateDescriptorPool, VkDevice device,                                           \
      const VkDescriptorPoolCreateInfo *pCreateInfo, const VkAllocationCallbacks *pAllocator,      \
      VkDescriptorPool *pDescriptorPool)                                                           \
    X(void, vkDestroyDescriptorPool, VkDevice device, VkDescriptorPool descriptorPool,             \
      const VkAllocationCallbacks *pAllocator)                                                     \
    X(VkResult, vkAllocateDescriptorSets, VkDevice device,                                         \
      const VkDescriptorSetAllocateInfo *pAllocateInfo, VkDescriptorSet *pDescriptorSets)          \
    X(void, vkUpdateDescriptorSets, VkDevice device, uint32_t descriptorWriteCount,                \
      const VkWriteDescriptorSet *pDescriptorWrites, uint32_t descriptorCopyCount,                 \
      const VkCopyDescriptorSet *pDescriptorCopies)                                                \
    X(VkResult, vkCreateCommandPool, VkDevice device, const VkCommandPoolCreateInfo *pCreateInfo,  \
      const VkAllocationCallbacks *pAllocator, VkCommandPool *pCommandPool)                        \
    X(void, vkDestroyCommandPool, VkDevice device, VkCommandPool commandPool,                      \
      const VkAllocationCallbacks *pAllocator)                                                     \
    X(VkResult, vkAllocateCommandBuffers, VkDevice device,                                         \
      const VkCommandBufferAllocateInfo *pAllocateInfo, VkCommandBuffer *pCommandBuffers)          \
    X(VkResult, vkBeginCommandBuffer, VkCommandBuffer commandBuffer,                               \
      const VkCommandBufferBeginInfo *pBeginInfo)                                                  \
    X(VkResult, vkEndCommandBuffer, VkCommandBuffer commandBuffer)                                 \
    X(void, vkCmdFillBuffer, VkCommandBuffer commandBuffer, VkBuffer dstBuffer,                    \
      VkDeviceSize dstOffset, VkDeviceSize size, uint32_t data)                                    \
    X(void, vkCmdPipelineBarrier, VkCommandBuffer commandBuffer,                                   \
      VkPipelineStageFlags srcStageMask, VkPipelineStageFlags dstStageMask,                        \
      VkDependencyFlags dependencyFlags, uint32_t memoryBarrierCount,                              \
      const VkMemoryBarrier *pMemoryBarriers, uint32_t bufferMemoryBarrierCount,                   \
      const VkBufferMemoryBarrier *pBufferMemoryBarriers, uint32_t imageMemoryBarrierCount,        \
      const VkImageMemoryBarrier *pImageMemoryBarriers)                                            \
    X(void, vkCmdBindPipeline, VkCommandBuffer commandBuffer,                                      \
      VkPipelineBindPoint pipelineBindPoint, VkPipeline pipeline)                                  \
    X(void, vkCmdBindDescriptorSets, VkCommandBuffer commandBuffer,                                \
      VkPipelineBindPoint pipelineBindPoint, VkPipelineLayout layout, uint32_t firstSet,           \
      uint32_t descriptorSetCount, const VkDescriptorSet *pDescriptorSets,                         \
      uint32_t dynamicOffsetCount, const uint32_t *pDynamicOffsets)                                \
    X(void, vkCmdDispatch, VkCommandBuffer commandBuffer, uint32_t groupCountX,                    \
      uint32_t groupCountY, uint32_t groupCountZ)                                                  \
    X(VkResult, vkQueueSubmit, VkQueue queue, uint32_t submitCount, const VkSubmitInfo *pSubmits,  \
      VkFence fence)                                                                               \
    X(VkResult, vkQueueWaitIdle, VkQueue queue)

#define DECLARE(ret, name, ...) ret (*name)(__VA_ARGS__);
typedef struct {
    VK_API(DECLARE)
} Driver;
#undef DECLARE
#ifdef VK_VERSION_1_2
#define CHECK(ret, name, ...)                                                                      \
    _Static_assert(_Generic((ret (*)(__VA_ARGS__))0, PFN_##name: 1, default: 0), #name);
VK_API(CHECK)
#undef CHECK
#endif

/* Runtime state */
static Driver vk;
static void *library;
static bool initialized, pinned;

typedef silex_gpu_status_t Status;
/* Explicit casts satisfy GCC -Werror=enum-conversion when <vulkan/vulkan.h> is included. */
#define ST_APPLICATION_INFO ((VkStructureType)0)
#define ST_INSTANCE_CREATE_INFO ((VkStructureType)1)
#define ST_DEVICE_QUEUE_CREATE_INFO ((VkStructureType)2)
#define ST_DEVICE_CREATE_INFO ((VkStructureType)3)
#define ST_SUBMIT_INFO ((VkStructureType)4)
#define ST_MEMORY_ALLOCATE_INFO ((VkStructureType)5)
#define ST_MAPPED_MEMORY_RANGE ((VkStructureType)6)
#define ST_BUFFER_CREATE_INFO ((VkStructureType)12)
#define ST_SHADER_MODULE_CREATE_INFO ((VkStructureType)16)
#define ST_PIPELINE_SHADER_STAGE_CREATE_INFO ((VkStructureType)18)
#define ST_COMPUTE_PIPELINE_CREATE_INFO ((VkStructureType)29)
#define ST_PIPELINE_LAYOUT_CREATE_INFO ((VkStructureType)30)
#define ST_DESCRIPTOR_SET_LAYOUT_CREATE_INFO ((VkStructureType)32)
#define ST_DESCRIPTOR_POOL_CREATE_INFO ((VkStructureType)33)
#define ST_DESCRIPTOR_SET_ALLOCATE_INFO ((VkStructureType)34)
#define ST_WRITE_DESCRIPTOR_SET ((VkStructureType)35)
#define ST_COMMAND_POOL_CREATE_INFO ((VkStructureType)39)
#define ST_COMMAND_BUFFER_ALLOCATE_INFO ((VkStructureType)40)
#define ST_COMMAND_BUFFER_BEGIN_INFO ((VkStructureType)42)
#define ST_MEMORY_BARRIER ((VkStructureType)46)
#define ST_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES ((VkStructureType)51)
#define ST_PHYSICAL_DEVICE_FEATURES_2 ((VkStructureType)1000059000)
#define SHADER_STAGE_COMPUTE_BIT ((VkShaderStageFlagBits)32)
#define PIPELINE_BIND_POINT_COMPUTE ((VkPipelineBindPoint)1)
#define STORAGE ((VkDescriptorType)7)
enum {
    API12 = (1u << 22) | (2u << 12),
    BUFFER_USAGE_STORAGE_BUFFER_BIT = 0x20,
    BUFFER_USAGE_TRANSFER_DST_BIT = 2,
    MEMORY_PROPERTY_HOST_VISIBLE_BIT = 2,
    MEMORY_PROPERTY_HOST_COHERENT_BIT = 4,
    QUEUE_COMPUTE_BIT = 2,
    COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT = 1,
    COMPUTE = 0x800,
    HOST = 0x4000,
    TRANSFER = 0x1000,
    SHADER_READ = 32,
    SHADER_WRITE = 64,
    HOST_READ = 0x2000,
    HOST_WRITE = 0x4000,
    TRANSFER_WRITE = 0x1000
};
typedef struct {
    VkInstance instance;
    VkDevice device;
    VkQueue queue;
    uint32_t family;
    VkPhysicalDeviceLimits limits;
    VkPhysicalDeviceMemoryProperties memory;
} Context;
typedef struct {
    VkBuffer buffer;
    VkDeviceMemory memory;
    unsigned char *mapped;
    uint64_t len, rounded;
    bool coherent;
} Allocation;
typedef struct {
    uint32_t kind, width;
} Arg;
typedef struct {
    char name[257];
    uint32_t local, count, bindings;
    Arg args[64];
    bool signed_abi, readonly[64];
} Signature;
typedef struct {
    VkShaderModule shader;
    uint32_t count;
    Signature entries[64];
} Program;
enum ResourceKind { Vacant, Session, Stream, Buffer, Module, Kernel };
typedef struct {
    enum ResourceKind kind;
    uint32_t generation, owner, parent;
    bool poisoned;
    union {
        Context ctx;
        Allocation alloc;
        Program *program;
        Signature *entry;
    };
} Resource;
enum { ResourceLimit = 1024 };
static Resource resources[ResourceLimit + 1];

static uint32_t reserve(enum ResourceKind kind, uint32_t owner) {
    for (uint32_t i = 1; i <= ResourceLimit; i++) {
        Resource *r = resources + i;
        if (r->kind != Vacant || r->generation == UINT32_MAX)
            continue;
        if (!r->generation)
            r->generation = 1;
        r->kind = kind;
        r->owner = owner;
        return i;
    }
    return 0;
}
static void retire(Resource *r) {
    if (r->kind == Module)
        free(r->program);
    *r = (Resource){.generation = r->generation == UINT32_MAX ? UINT32_MAX : r->generation + 1};
}
static Status check(uint32_t id, uint32_t gen, enum ResourceKind kind, uint32_t owner) {
    if (!initialized)
        return SILEX_GPU_ERR_NOT_INITIALIZED;
    if (!id || id > ResourceLimit || !gen)
        return SILEX_GPU_ERR_INVALID_HANDLE;
    Resource *r = resources + id;
    if (gen < r->generation)
        return SILEX_GPU_ERR_STALE_HANDLE;
    if (gen != r->generation || kind != r->kind)
        return SILEX_GPU_ERR_INVALID_HANDLE;
    if (owner != r->owner)
        return SILEX_GPU_ERR_FOREIGN_HANDLE;
    return r->poisoned ? SILEX_GPU_ERR_SESSION_POISONED : 0;
}
#define CHECK_HANDLE(h, k, o) check((h).id, (h).generation, k, o)
#define TRY(expr)                                                                                  \
    do {                                                                                           \
        Status error_ = (expr);                                                                    \
        if (error_)                                                                                \
            return error_;                                                                         \
    } while (0)
static Status validate_session(silex_gpu_session_t s) { return CHECK_HANDLE(s, Session, 0); }
static Status validate_stream(silex_gpu_session_t s, silex_gpu_stream_t t) {
    TRY(validate_session(s));
    return CHECK_HANDLE(t, Stream, s.id);
}
/* No Vulkan cleanup can follow a failed submission, wait or wipe. Only
 * host metadata is retired. Keep the loader reference for process life. */
static Status poison(uint32_t id) {
    pinned = true;
    resources[id].poisoned = true;
    for (uint32_t i = 1; i <= ResourceLimit; i++)
        if (resources[i].owner == id)
            retire(resources + i);
    return SILEX_GPU_ERR_DEVICE_FAULT;
}

static Status rt_init(uint32_t version) {
    if (version != SILEX_GPU_RT_ABI_VERSION)
        return SILEX_GPU_ERR_ABI_MISMATCH;
    if (SILEX_VULKAN_LOADER_PATH[0] != '/')
        return SILEX_GPU_ERR_INVALID_ARG;
    initialized = true;
    return 0;
}
static Status load_driver(void) {
    if (library)
        return 0;
    void *lib = dlopen(SILEX_VULKAN_LOADER_PATH, RTLD_NOW | RTLD_LOCAL);
    if (!lib)
        return SILEX_GPU_ERR_UNSUPPORTED;
    Driver driver;
#define LOAD(ret, name, ...)                                                                       \
    driver.name = (ret (*)(__VA_ARGS__))dlsym(lib, #name);                                         \
    if (!driver.name) {                                                                            \
        dlclose(lib);                                                                              \
        return SILEX_GPU_ERR_UNSUPPORTED;                                                          \
    }
    VK_API(LOAD)
#undef LOAD
    vk = driver;
    library = lib;
    return 0;
}
static Status open_device(Context *c, uint32_t ordinal) {
    VkApplicationInfo app = {.sType = ST_APPLICATION_INFO, .apiVersion = API12};
    VkInstanceCreateInfo ci = {.sType = ST_INSTANCE_CREATE_INFO, .pApplicationInfo = &app};
    VkInstance instance;
    if (vk.vkCreateInstance(&ci, NULL, &instance))
        return SILEX_GPU_ERR_UNSUPPORTED;
    c->instance = instance;
    uint32_t n = 0;
    if (vk.vkEnumeratePhysicalDevices(instance, &n, NULL))
        return SILEX_GPU_ERR_DEVICE_FAULT;
    if (ordinal >= n)
        return SILEX_GPU_ERR_OUT_OF_RANGE;
    VkPhysicalDevice *devices = calloc(n, sizeof(*devices));
    if (!devices)
        return SILEX_GPU_ERR_CAPACITY;
    VkResult result = vk.vkEnumeratePhysicalDevices(instance, &n, devices);
    if (result || ordinal >= n) {
        free(devices);
        return result ? SILEX_GPU_ERR_DEVICE_FAULT : SILEX_GPU_ERR_OUT_OF_RANGE;
    }
    VkPhysicalDevice physical = devices[ordinal];
    free(devices);
    VkPhysicalDeviceProperties props = {0};
    vk.vkGetPhysicalDeviceProperties(physical, &props);
    if (props.apiVersion < API12)
        return SILEX_GPU_ERR_UNSUPPORTED;
    c->limits = props.limits;
    VkPhysicalDeviceVulkan12Features extra = {.sType = ST_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES};
    VkPhysicalDeviceFeatures2 features = {.sType = ST_PHYSICAL_DEVICE_FEATURES_2, .pNext = &extra};
    vk.vkGetPhysicalDeviceFeatures2(physical, &features);
    VkPhysicalDeviceFeatures f = features.features;
    if (!f.robustBufferAccess || !f.shaderInt64 || !f.shaderInt16 || !f.shaderFloat64 ||
        !extra.shaderInt8)
        return SILEX_GPU_ERR_UNSUPPORTED;
    vk.vkGetPhysicalDeviceMemoryProperties(physical, &c->memory);
    vk.vkGetPhysicalDeviceQueueFamilyProperties(physical, &n, NULL);
    if (!n)
        return SILEX_GPU_ERR_UNSUPPORTED;
    VkQueueFamilyProperties *families = calloc(n, sizeof(*families));
    if (!families)
        return SILEX_GPU_ERR_CAPACITY;
    vk.vkGetPhysicalDeviceQueueFamilyProperties(physical, &n, families);
    uint32_t i = 0;
    while (i < n && (!(families[i].queueFlags & QUEUE_COMPUTE_BIT) || !families[i].queueCount))
        i++;
    free(families);
    if (i == n)
        return SILEX_GPU_ERR_UNSUPPORTED;
    c->family = i;
    float priority = 1;
    VkDeviceQueueCreateInfo q = {.sType = ST_DEVICE_QUEUE_CREATE_INFO,
                                 .queueFamilyIndex = i,
                                 .queueCount = 1,
                                 .pQueuePriorities = &priority};
    f = (VkPhysicalDeviceFeatures){
        .robustBufferAccess = 1, .shaderFloat64 = 1, .shaderInt64 = 1, .shaderInt16 = 1};
    extra = (VkPhysicalDeviceVulkan12Features){.sType = ST_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
                                               .shaderInt8 = 1};
    VkDeviceCreateInfo info = {.sType = ST_DEVICE_CREATE_INFO,
                               .pNext = &extra,
                               .queueCreateInfoCount = 1,
                               .pQueueCreateInfos = &q,
                               .pEnabledFeatures = &f};
    VkDevice device;
    if (vk.vkCreateDevice(physical, &info, NULL, &device))
        return SILEX_GPU_ERR_UNSUPPORTED;
    c->device = device;
    vk.vkGetDeviceQueue(device, i, 0, &c->queue);
    return 0;
}
static Status session_open(uint32_t mode, uint32_t protection, uint32_t ordinal,
                           silex_gpu_session_t *out) {
    if (!out)
        return SILEX_GPU_ERR_INVALID_ARG;
    *out = (silex_gpu_session_t){0};
    if (!initialized)
        return SILEX_GPU_ERR_NOT_INITIALIZED;
    if (mode == SILEX_GPU_MODE_SIM)
        return SILEX_GPU_ERR_UNSUPPORTED;
    if (mode != SILEX_GPU_MODE_REAL || protection > 1)
        return SILEX_GPU_ERR_INVALID_ARG;
    if (protection)
        return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
    TRY(load_driver());
    uint32_t id = reserve(Session, 0);
    if (!id)
        return SILEX_GPU_ERR_CAPACITY;
    Context *c = &resources[id].ctx;
    Status status = open_device(c, ordinal);
    if (status) {
        if (c->instance)
            vk.vkDestroyInstance(c->instance, NULL);
        retire(resources + id);
        return status;
    }
    *out = (silex_gpu_session_t){id, resources[id].generation};
    return 0;
}
static Status stream_create(silex_gpu_session_t s, silex_gpu_stream_t *out) {
    if (!out)
        return SILEX_GPU_ERR_INVALID_ARG;
    *out = (silex_gpu_stream_t){0};
    TRY(validate_session(s));
    uint32_t id = reserve(Stream, s.id);
    if (!id)
        return SILEX_GPU_ERR_CAPACITY;
    *out = (silex_gpu_stream_t){id, resources[id].generation};
    return 0;
}
static Status stream_destroy(silex_gpu_session_t s, silex_gpu_stream_t t) {
    TRY(validate_stream(s, t));
    retire(resources + t.id);
    return 0;
}
static Status stream_sync(silex_gpu_session_t s, silex_gpu_stream_t t) {
    TRY(validate_stream(s, t));
    return vk.vkQueueWaitIdle(resources[s.id].ctx.queue) ? poison(s.id) : 0;
}
static bool ranges_overlap(const void *a, uint64_t alen, const void *b, uint64_t blen) {
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return alen && blen && (x <= y ? y - x < alen : x - y < blen);
}

static bool initial(char c) { return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
static bool digit(char c) { return c >= '0' && c <= '9'; }
static bool consume(const char **p, const char *token) {
    size_t n = strlen(token);
    if (strncmp(*p, token, n))
        return false;
    *p += n;
    return true;
}

/* Each buffer owns a complete allocation. A whole mapped memory range
 * satisfies nonCoherentAtomSize even when the logical length is odd. */
static Status cache_sync(Context *c, Allocation *a, bool flush) {
    if (a->coherent)
        return 0;
    VkMappedMemoryRange range = {
        .sType = ST_MAPPED_MEMORY_RANGE, .memory = a->memory, .size = UINT64_MAX};
    VkResult r = flush ? vk.vkFlushMappedMemoryRanges(c->device, 1, &range)
                       : vk.vkInvalidateMappedMemoryRanges(c->device, 1, &range);
    return r ? SILEX_GPU_ERR_DEVICE_FAULT : 0;
}
static void release(Context *c, Allocation *a) {
    if (a->mapped)
        vk.vkUnmapMemory(c->device, a->memory);
    if (a->buffer)
        vk.vkDestroyBuffer(c->device, a->buffer, NULL);
    if (a->memory)
        vk.vkFreeMemory(c->device, a->memory, NULL);
}
static Status allocate(Context *c, uint64_t len, Allocation *a) {
    if (!len)
        return SILEX_GPU_ERR_INVALID_ARG;
    if (len > (1ULL << 34))
        return SILEX_GPU_ERR_OVERFLOW;
    a->len = len;
    a->rounded = (len + 7) & ~7ULL;
    if (a->rounded > c->limits.maxStorageBufferRange)
        return SILEX_GPU_ERR_OUT_OF_RANGE;
    VkBufferCreateInfo bi = {.sType = ST_BUFFER_CREATE_INFO,
                             .size = a->rounded,
                             .usage =
                                 BUFFER_USAGE_STORAGE_BUFFER_BIT | BUFFER_USAGE_TRANSFER_DST_BIT};
    VkBuffer buffer;
    if (vk.vkCreateBuffer(c->device, &bi, NULL, &buffer))
        return SILEX_GPU_ERR_DEVICE_FAULT;
    a->buffer = buffer;
    VkMemoryRequirements req;
    vk.vkGetBufferMemoryRequirements(c->device, buffer, &req);
    for (uint32_t i = 0; i < c->memory.memoryTypeCount && i < 32; i++) {
        uint32_t flags = c->memory.memoryTypes[i].propertyFlags;
        if (!(req.memoryTypeBits & (1u << i)) || !(flags & MEMORY_PROPERTY_HOST_VISIBLE_BIT))
            continue;
        a->coherent = (flags & MEMORY_PROPERTY_HOST_COHERENT_BIT) != 0;
        VkMemoryAllocateInfo mi = {
            .sType = ST_MEMORY_ALLOCATE_INFO, .allocationSize = req.size, .memoryTypeIndex = i};
        VkDeviceMemory mem;
        if (vk.vkAllocateMemory(c->device, &mi, NULL, &mem))
            break;
        a->memory = mem;
        void *ptr;
        if (vk.vkBindBufferMemory(c->device, buffer, mem, 0) ||
            vk.vkMapMemory(c->device, mem, 0, UINT64_MAX, 0, &ptr))
            break;
        a->mapped = ptr;
        memset(ptr, 0, a->rounded);
        if (!cache_sync(c, a, true))
            return 0;
        break;
    }
    release(c, a);
    *a = (Allocation){0};
    return SILEX_GPU_ERR_DEVICE_FAULT;
}
static Status buffer_alloc(silex_gpu_session_t s, uint64_t n, uint32_t protection,
                           silex_gpu_buffer_t *out) {
    if (!out)
        return SILEX_GPU_ERR_INVALID_ARG;
    *out = (silex_gpu_buffer_t){0};
    TRY(validate_session(s));
    if (protection > 1)
        return SILEX_GPU_ERR_INVALID_ARG;
    if (protection)
        return SILEX_GPU_ERR_PROTECTION_MISMATCH;
    uint32_t id = reserve(Buffer, s.id);
    if (!id)
        return SILEX_GPU_ERR_CAPACITY;
    Status status = allocate(&resources[s.id].ctx, n, &resources[id].alloc);
    if (status) {
        retire(resources + id);
        return status;
    }
    *out = (silex_gpu_buffer_t){id, resources[id].generation};
    return 0;
}
static Status transfer(silex_gpu_session_t s, silex_gpu_stream_t t, silex_gpu_buffer_t b,
                       uint64_t off, void *host, uint64_t cap, uint64_t n, uint32_t dir,
                       uint32_t protection, uint64_t *done) {
    if (!done || (host && ranges_overlap(host, cap, done, sizeof(*done))))
        return SILEX_GPU_ERR_INVALID_ARG;
    *done = 0;
    TRY(validate_stream(s, t));
    TRY(CHECK_HANDLE(b, Buffer, s.id));
    if (!host || protection > 1)
        return SILEX_GPU_ERR_INVALID_ARG;
    if (cap > UINTPTR_MAX - (uintptr_t)host)
        return SILEX_GPU_ERR_OVERFLOW;
    if (protection)
        return SILEX_GPU_ERR_PROTECTION_MISMATCH;
    if (dir != SILEX_GPU_DIR_H2D && dir != SILEX_GPU_DIR_D2H)
        return SILEX_GPU_ERR_DIRECTION_MISMATCH;
    Allocation *a = &resources[b.id].alloc;
    if (off > a->len || n > a->len - off || n > cap)
        return SILEX_GPU_ERR_OUT_OF_RANGE;
    if (ranges_overlap(host, cap, a->mapped, a->rounded))
        return SILEX_GPU_ERR_INVALID_ARG;
    Context *c = &resources[s.id].ctx;
    /* Preserve device writes in the rest of a partially updated atom. */
    TRY(cache_sync(c, a, false));
    if (dir == SILEX_GPU_DIR_H2D) {
        memcpy(a->mapped + off, host, n);
        TRY(cache_sync(c, a, true));
    } else
        memcpy(host, a->mapped + off, n);
    *done = n;
    return 0;
}

typedef struct {
    VkCommandPool pool;
    VkCommandBuffer cmd;
} Commands;
static bool begin(Context *c, Commands *work) {
    VkCommandPoolCreateInfo pi = {.sType = ST_COMMAND_POOL_CREATE_INFO,
                                  .queueFamilyIndex = c->family};
    VkCommandPool pool;
    if (vk.vkCreateCommandPool(c->device, &pi, NULL, &pool))
        return false;
    work->pool = pool;
    VkCommandBufferAllocateInfo ai = {
        .sType = ST_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = pool, .commandBufferCount = 1};
    VkCommandBufferBeginInfo bi = {.sType = ST_COMMAND_BUFFER_BEGIN_INFO,
                                   .flags = COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT};
    return !vk.vkAllocateCommandBuffers(c->device, &ai, &work->cmd) &&
           !vk.vkBeginCommandBuffer(work->cmd, &bi);
}
static void barrier(VkCommandBuffer cmd, uint32_t src, uint32_t dst, uint32_t from, uint32_t to) {
    VkMemoryBarrier m = {.sType = ST_MEMORY_BARRIER, .srcAccessMask = from, .dstAccessMask = to};
    vk.vkCmdPipelineBarrier(cmd, src, dst, 0, 1, &m, 0, NULL, 0, NULL);
}
static Status submit(uint32_t id, Commands *work) {
    Context *c = &resources[id].ctx;
    VkSubmitInfo info = {
        .sType = ST_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &work->cmd};
    if (vk.vkEndCommandBuffer(work->cmd) || vk.vkQueueSubmit(c->queue, 1, &info, NULL) ||
        vk.vkQueueWaitIdle(c->queue))
        return poison(id);
    return 0;
}
static Status wipe(uint32_t id, Allocation *a) {
    Context *c = &resources[id].ctx;
    Commands work = {0};
    if (!begin(c, &work))
        return poison(id);
    vk.vkCmdFillBuffer(work.cmd, a->buffer, 0, a->rounded, 0);
    barrier(work.cmd, TRANSFER, HOST | COMPUTE, TRANSFER_WRITE,
            HOST_READ | SHADER_READ | SHADER_WRITE);
    TRY(submit(id, &work));
    vk.vkDestroyCommandPool(c->device, work.pool, NULL);
    return 0;
}
static Status buffer_wipe(silex_gpu_session_t s, silex_gpu_stream_t t, silex_gpu_buffer_t b) {
    TRY(validate_stream(s, t));
    TRY(CHECK_HANDLE(b, Buffer, s.id));
    return wipe(s.id, &resources[b.id].alloc);
}
static Status buffer_free(silex_gpu_session_t s, silex_gpu_buffer_t b) {
    TRY(validate_session(s));
    TRY(CHECK_HANDLE(b, Buffer, s.id));
    Resource *r = resources + b.id;
    TRY(wipe(s.id, &r->alloc));
    release(&resources[s.id].ctx, &r->alloc);
    retire(r);
    return 0;
}
static Status session_close(silex_gpu_session_t s) {
    Status status = validate_session(s);
    if (status && status != SILEX_GPU_ERR_SESSION_POISONED)
        return status;
    Resource *session = resources + s.id;
    Context *c = &session->ctx;
    /* Drain every wipe before freeing any long-lived object. */
    status = 0;
    for (uint32_t i = 1; i <= ResourceLimit; i++) {
        Resource *r = resources + i;
        if (r->owner == s.id && r->kind == Buffer && (status = wipe(s.id, &r->alloc)))
            break;
    }
    if (!session->poisoned) {
        for (uint32_t i = 1; i <= ResourceLimit; i++) {
            Resource *r = resources + i;
            if (r->owner != s.id)
                continue;
            if (r->kind == Buffer)
                release(c, &r->alloc);
            if (r->kind == Module)
                vk.vkDestroyShaderModule(c->device, r->program->shader, NULL);
            retire(r);
        }
        vk.vkDestroyDevice(c->device, NULL);
        vk.vkDestroyInstance(c->instance, NULL);
    }
    /* A failed close-time wipe quarantines the device, instance and loader.
     * Retire the session even then so a close retry returns STALE_HANDLE. */
    retire(session);
    return status;
}
static void rt_shutdown(void) {
    for (uint32_t i = 1; i <= ResourceLimit; i++)
        if (resources[i].kind == Session)
            session_close((silex_gpu_session_t){i, resources[i].generation});
    if (library && !pinned) {
        dlclose(library);
        library = NULL;
        vk = (Driver){0};
    }
    initialized = false;
}

#define INVALID SILEX_GPU_ERR_MODULE_INVALID
static bool decimal(const char **p, uint32_t *out) {
    if (!digit(**p) || (**p == '0' && digit((*p)[1])))
        return false;
    uint64_t n = 0;
    while (digit(**p)) {
        n = n * 10 + (uint32_t)(*(*p)++ - '0');
        if (n > UINT32_MAX)
            return false;
    }
    *out = (uint32_t)n;
    return true;
}
static bool identifier(const char *p, size_t len) {
    if (!len || len > 256 || !initial(*p))
        return false;
    for (size_t i = 1; i < len; i++)
        if (!initial(p[i]) && !digit(p[i]))
            return false;
    return true;
}
static Signature *find_entry(Program *m, const char *name, size_t len) {
    for (uint32_t i = 0; i < m->count; i++)
        if (strlen(m->entries[i].name) == len && !memcmp(m->entries[i].name, name, len))
            return &m->entries[i];
    return NULL;
}
static Status record(Program *m, const char *p, const VkPhysicalDeviceLimits *l) {
    if (!consume(&p, "silex.spv.abi.v2 "))
        return INVALID;
    const char *end = strchr(p, ' ');
    if (!end)
        return INVALID;
    Signature *k = find_entry(m, p, (size_t)(end - p));
    uint32_t local, shared;
    p = end;
    if (!k || !k->local || k->signed_abi || !consume(&p, " local_size_x=") ||
        !decimal(&p, &local) || local != k->local || !consume(&p, " shared_bytes=") ||
        !decimal(&p, &shared) || shared > l->maxComputeSharedMemorySize || !consume(&p, " args="))
        return INVALID;
    k->signed_abi = true;
    if (!strcmp(p, "none"))
        return 0;
    do {
        if (k->bindings >= 64)
            return INVALID;
        Arg *a = &k->args[k->count++];
        if (consume(&p, "u64@host")) {
            a->kind = SILEX_GPU_ARG_SCALAR_U64;
        } else {
            if (consume(&p, "ro"))
                a->kind = SILEX_GPU_ARG_SLICE_RO;
            else if (consume(&p, "rw"))
                a->kind = SILEX_GPU_ARG_SLICE_RW;
            else
                return INVALID;
            if (!decimal(&p, &a->width) ||
                (!consume(&p, "@gpu") && !consume(&p, "@host") && !consume(&p, "@dma_shared") &&
                 !consume(&p, "@enclave")))
                return INVALID;
            if (a->width == 16 || a->width == 32)
                return SILEX_GPU_ERR_UNSUPPORTED;
            if ((a->width != 1 && a->width != 2 && a->width != 4 && a->width != 8) ||
                k->bindings >= 63)
                return INVALID;
            k->readonly[k->bindings++] = a->kind == SILEX_GPU_ARG_SLICE_RO;
        }
        k->readonly[k->bindings++] = true;
    } while (consume(&p, ","));
    if (*p || k->bindings > l->maxPerStageDescriptorStorageBuffers ||
        k->bindings > l->maxDescriptorSetStorageBuffers)
        return INVALID;
    return 0;
}
/* No allocation or array index is derived from the module's ID bound. */
enum { TableSize = 16384 };
typedef struct {
    uint32_t id, op, storage, type, binding, member_count;
    bool set, bound, readonly, member, used;
} Symbol;
typedef struct {
    uint32_t id, n;
    const uint32_t *interface;
} Entry;
typedef struct {
    Symbol table[TableSize];
    Entry entries[64];
    uint32_t bound;
} Parser;
static Symbol *symbol(Parser *parser, uint32_t id) {
    if (!id || id >= parser->bound)
        return NULL;
    uint32_t start = (id * 2654435761u) >> 18;
    for (uint32_t i = 0; i < 128; i++) {
        Symbol *s = &parser->table[(start + i) % TableSize];
        if (!s->id || s->id == id) {
            s->id = id;
            return s;
        }
    }
    return NULL;
}
static size_t literal(const uint32_t *words, size_t n) {
    const char *p = (const char *)words, *end = memchr(p, 0, n * 4);
    if (!end)
        return 0;
    size_t len = (size_t)(end - p) + 1;
    size_t count = (len + 3) / 4;
    for (size_t i = len; i < count * 4; i++)
        if (p[i])
            return 0;
    return count;
}
static Status interfaces(Parser *parser, Program *m) {
    for (uint32_t i = 0; i < m->count; i++) {
        Entry *e = parser->entries + i;
        Signature *k = m->entries + i;
        if (!k->signed_abi)
            return INVALID;
        bool seen[64] = {0};
        uint32_t n = 0;
        for (uint32_t j = 0; j < e->n; j++) {
            Symbol *v = symbol(parser, e->interface[j]);
            if (!v || v->op != 59)
                return INVALID;
            if (v->storage == 1 || v->storage == 4)
                continue;
            if (v->storage != 12 || !v->set || !v->bound || v->binding >= k->bindings ||
                seen[v->binding])
                return INVALID;
            seen[v->binding] = true;
            n++;
            v->used = true;
            Symbol *ptr = symbol(parser, v->type);
            if (!ptr || ptr->op != 32 || ptr->storage != 12)
                return INVALID;
            Symbol *st = symbol(parser, ptr->type);
            if (!st || st->op != 30 || st->member_count != 1 ||
                (k->readonly[v->binding] && !v->readonly && !st->member))
                return INVALID;
        }
        if (n != k->bindings)
            return INVALID;
    }
    for (size_t i = 0; i < TableSize; i++) {
        Symbol *v = parser->table + i;
        if (v->op == 59 && v->storage == 12 && !v->used)
            return INVALID;
        if ((v->bound || v->set) && !v->used)
            return INVALID;
    }
    return 0;
}
static Status parse(Parser *parser, Program *m, const uint32_t *w, size_t n,
                    const VkPhysicalDeviceLimits *l) {
    if (w[0] != 0x07230203 || w[1] != 0x00010500 || !w[3] || w[4])
        return INVALID;
    parser->bound = w[3];
    bool shader = false;
    for (size_t pos = 5; pos < n;) {
        const uint32_t *p = w + pos;
        uint32_t op = *p & 65535, wc = *p >> 16;
        if (!wc || wc > n - pos)
            return INVALID;
        pos += wc;
        switch (op) {
        case 17:
            if (wc != 2)
                return INVALID;
            if (p[1] == 1)
                shader = true;
            else if (p[1] != 10 && p[1] != 11 && p[1] != 22 && p[1] != 39)
                return INVALID;
            break;
        case 15: {
            if (wc < 4 || p[1] != 5 || m->count >= 64 || !p[2] || p[2] >= w[3])
                return INVALID;
            size_t words = literal(p + 3, wc - 3);
            if (!words)
                return INVALID;
            const char *name = (const char *)(p + 3);
            size_t len = strlen(name);
            if (!identifier(name, len) || find_entry(m, name, len))
                return INVALID;
            for (uint32_t j = 0; j < m->count; j++)
                if (parser->entries[j].id == p[2])
                    return INVALID;
            Entry *e = &parser->entries[m->count];
            e->id = p[2];
            e->interface = p + 3 + words;
            e->n = wc - 3 - (uint32_t)words;
            memcpy(m->entries[m->count++].name, name, len + 1);
            break;
        }
        case 16: {
            if (wc != 6 || p[2] != 17 || !p[3] || p[3] > 1024 ||
                p[3] > l->maxComputeWorkGroupSize[0] || p[3] > l->maxComputeWorkGroupInvocations ||
                p[4] != 1 || p[5] != 1)
                return INVALID;
            uint32_t i = 0;
            while (i < m->count && parser->entries[i].id != p[1])
                i++;
            if (i == m->count || m->entries[i].local)
                return INVALID;
            m->entries[i].local = p[3];
            break;
        }
        case 330: {
            if (wc < 2 || literal(p + 1, wc - 1) != wc - 1)
                return INVALID;
            const char *line = (const char *)(p + 1);
            TRY(record(m, line, l));
            break;
        }
        case 71: {
            if (wc < 3)
                return INVALID;
            /* BuiltIn WorkgroupSize can override the validated LocalSize. */
            if (p[2] == 11 && (wc != 4 || p[3] == 25))
                return INVALID;
            if (p[2] != 33 && p[2] != 34 && p[2] != 24)
                break;
            Symbol *v = symbol(parser, p[1]);
            if (!v)
                return INVALID;
            if (p[2] == 24) {
                if (wc != 3 || v->readonly)
                    return INVALID;
                v->readonly = true;
            } else if (wc != 4)
                return INVALID;
            else if (p[2] == 33) {
                if (v->bound)
                    return INVALID;
                v->bound = true;
                v->binding = p[3];
            } else {
                if (v->set || p[3])
                    return INVALID;
                v->set = true;
            }
            break;
        }
        case 72: {
            if (wc < 4)
                return INVALID;
            if (p[3] == 24) {
                Symbol *st = symbol(parser, p[1]);
                if (!st || wc != 4 || p[2] || st->member)
                    return INVALID;
                st->member = true;
            }
            break;
        }
        case 30:
        case 32:
        case 59: {
            if ((op == 30 && wc < 2) || (op == 32 && wc != 4) || (op == 59 && (wc < 4 || wc > 5)))
                return INVALID;
            Symbol *v = symbol(parser, p[op == 59 ? 2 : 1]);
            if (!v || v->op)
                return INVALID;
            v->op = op;
            if (op == 30) {
                v->member_count = wc - 2;
            } else if (op == 59) {
                v->storage = p[3];
                v->type = p[1];
                if (v->storage != 12 && v->storage != 1 && v->storage != 4 && v->storage != 7)
                    return INVALID;
            } else if (op == 32) {
                v->storage = p[2];
                v->type = p[3];
            }
            break;
        }
        case 73:
        case 74:
        case 75:
        case 331:
        case 332:
            return INVALID;
        default:
            break;
        }
    }
    return shader && m->count ? interfaces(parser, m) : INVALID;
}
static Status module_load(silex_gpu_session_t s, uint32_t format, const uint8_t *bytes, uint64_t n,
                          silex_gpu_module_t *out) {
    if (!out || (bytes && ranges_overlap(bytes, n, out, sizeof(*out))))
        return SILEX_GPU_ERR_INVALID_ARG;
    *out = (silex_gpu_module_t){0};
    TRY(validate_session(s));
    if (format != SILEX_GPU_MODULE_SPIRV)
        return SILEX_GPU_ERR_UNSUPPORTED;
    if (!bytes || n < 20 || n > 16 * 1024 * 1024 || n % 4)
        return INVALID;
    uint32_t id = reserve(Module, s.id);
    if (!id)
        return SILEX_GPU_ERR_CAPACITY;
    Program *m = calloc(1, sizeof(*m));
    resources[id].program = m;
    Parser *parser = calloc(1, sizeof(*parser));
    uint32_t *copy = malloc(n);
    Context *c = &resources[s.id].ctx;
    Status status = SILEX_GPU_ERR_CAPACITY;
    if (copy && m && parser) {
        /* The caller can supply an unaligned byte array. Establish uint32_t
         * effective type in the owned allocation before indexing words. */
        for (size_t i = 0; i < n / 4; i++) {
            uint32_t word;
            memcpy(&word, bytes + i * 4, sizeof word);
            copy[i] = word;
        }
        status = parse(parser, m, copy, n / 4, &c->limits);
        VkShaderModuleCreateInfo info = {
            .sType = ST_SHADER_MODULE_CREATE_INFO, .codeSize = n, .pCode = copy};
        if (!status && vk.vkCreateShaderModule(c->device, &info, NULL, &m->shader))
            status = INVALID;
    }
    free(copy);
    free(parser);
    if (status)
        retire(resources + id);
    else
        *out = (silex_gpu_module_t){id, resources[id].generation};
    return status;
}
static Status module_unload(silex_gpu_session_t s, silex_gpu_module_t m) {
    TRY(validate_session(s));
    TRY(CHECK_HANDLE(m, Module, s.id));
    for (uint32_t i = 1; i <= ResourceLimit; i++)
        if (resources[i].parent == m.id)
            retire(resources + i);
    vk.vkDestroyShaderModule(resources[s.id].ctx.device, resources[m.id].program->shader, NULL);
    retire(resources + m.id);
    return 0;
}
static Status kernel_get(silex_gpu_session_t s, silex_gpu_module_t m, const char *name, uint64_t n,
                         silex_gpu_kernel_t *out) {
    if (!out || (name && ranges_overlap(name, n, out, sizeof(*out))))
        return SILEX_GPU_ERR_INVALID_ARG;
    *out = (silex_gpu_kernel_t){0};
    TRY(validate_session(s));
    TRY(CHECK_HANDLE(m, Module, s.id));
    if (!name || !identifier(name, n))
        return SILEX_GPU_ERR_INVALID_ARG;
    Signature *k = find_entry(resources[m.id].program, name, n);
    if (!k)
        return SILEX_GPU_ERR_KERNEL_NOT_FOUND;
    uint32_t id = reserve(Kernel, s.id);
    if (!id)
        return SILEX_GPU_ERR_CAPACITY;
    resources[id].parent = m.id;
    resources[id].entry = k;
    *out = (silex_gpu_kernel_t){id, resources[id].generation};
    return 0;
}

#define BAD_LAUNCH SILEX_GPU_ERR_LAUNCH_INVALID
static Status validate_args(uint32_t id, const Signature *k, const silex_gpu_arg_t *args) {
    uint64_t align = resources[id].ctx.limits.minStorageBufferOffsetAlignment;
    if (align < 8)
        align = 8;
    for (uint32_t i = 0; i < k->count; i++) {
        const silex_gpu_arg_t *a = args + i;
        if (a->kind != k->args[i].kind || a->_pad)
            return BAD_LAUNCH;
        if (a->kind == SILEX_GPU_ARG_SCALAR_U64) {
            if (a->buffer.id || a->buffer.generation || a->byte_offset || a->elem_count ||
                a->elem_bytes || a->protection)
                return BAD_LAUNCH;
            continue;
        }
        if (a->elem_bytes == 16 || a->elem_bytes == 32)
            return SILEX_GPU_ERR_UNSUPPORTED;
        if (a->elem_bytes != k->args[i].width || a->scalar_u64 ||
            (!a->elem_count && a->kind == SILEX_GPU_ARG_SLICE_RW))
            return BAD_LAUNCH;
        TRY(CHECK_HANDLE(a->buffer, Buffer, id));
        if (a->protection)
            return SILEX_GPU_ERR_PROTECTION_MISMATCH;
        uint64_t len = resources[a->buffer.id].alloc.len;
        if (a->byte_offset % align || a->byte_offset > len ||
            a->elem_count > (len - a->byte_offset) / 8)
            return BAD_LAUNCH;
        for (uint32_t j = 0; j < i; j++)
            if (args[j].buffer.id == a->buffer.id)
                return BAD_LAUNCH;
    }
    return 0;
}
typedef struct {
    Commands work;
    VkDescriptorSetLayout set_layout;
    VkPipelineLayout layout;
    VkPipeline pipeline;
    VkDescriptorPool pool;
    VkDescriptorSet set;
    Allocation staging[64];
    VkDescriptorBufferInfo info[64];
} Dispatch;

static Status stage(Context *c, Dispatch *d, uint32_t i, uint64_t value) {
    Allocation *a = &d->staging[i];
    TRY(allocate(c, 8, a));
    memcpy(a->mapped, &value, 8);
    d->info[i] = (VkDescriptorBufferInfo){a->buffer, 0, 8};
    return cache_sync(c, a, true);
}
static Status descriptors(Context *c, Dispatch *d, const Signature *k,
                          const silex_gpu_arg_t *args) {
    VkDescriptorSetLayoutBinding bindings[64];
    VkWriteDescriptorSet writes[64];
    uint32_t n = k->bindings;
    for (uint32_t i = 0; i < n; i++)
        bindings[i] = (VkDescriptorSetLayoutBinding){i, STORAGE, 1, SHADER_STAGE_COMPUTE_BIT, NULL};
    VkDescriptorSetLayoutCreateInfo si = {
        .sType = ST_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, .bindingCount = n, .pBindings = bindings};
    VkDescriptorSetLayout layout;
    if (vk.vkCreateDescriptorSetLayout(c->device, &si, NULL, &layout))
        return SILEX_GPU_ERR_DEVICE_FAULT;
    d->set_layout = layout;
    VkDescriptorPoolSize size = {STORAGE, n};
    VkDescriptorPoolCreateInfo pi = {.sType = ST_DESCRIPTOR_POOL_CREATE_INFO,
                                     .maxSets = 1,
                                     .poolSizeCount = 1,
                                     .pPoolSizes = &size};
    VkDescriptorPool pool;
    if (vk.vkCreateDescriptorPool(c->device, &pi, NULL, &pool))
        return SILEX_GPU_ERR_DEVICE_FAULT;
    d->pool = pool;
    VkDescriptorSetAllocateInfo ai = {.sType = ST_DESCRIPTOR_SET_ALLOCATE_INFO,
                                      .descriptorPool = pool,
                                      .descriptorSetCount = 1,
                                      .pSetLayouts = &layout};
    if (vk.vkAllocateDescriptorSets(c->device, &ai, &d->set))
        return SILEX_GPU_ERR_DEVICE_FAULT;
    uint32_t b = 0;
    for (uint32_t i = 0; i < k->count; i++) {
        const silex_gpu_arg_t *a = args + i;
        if (a->kind == SILEX_GPU_ARG_SCALAR_U64) {
            TRY(stage(c, d, b++, a->scalar_u64));
            continue;
        }
        if (!a->elem_count) {
            TRY(stage(c, d, b, 0));
        } else
            d->info[b] = (VkDescriptorBufferInfo){resources[a->buffer.id].alloc.buffer,
                                                  a->byte_offset, a->elem_count * 8};
        b++;
        TRY(stage(c, d, b++, a->elem_count));
    }
    for (uint32_t i = 0; i < n; i++)
        writes[i] = (VkWriteDescriptorSet){.sType = ST_WRITE_DESCRIPTOR_SET,
                                           .dstSet = d->set,
                                           .dstBinding = i,
                                           .descriptorCount = 1,
                                           .descriptorType = STORAGE,
                                           .pBufferInfo = &d->info[i]};
    vk.vkUpdateDescriptorSets(c->device, n, writes, 0, NULL);
    return 0;
}
static Status prepare(Context *c, Dispatch *d, const Signature *k, const silex_gpu_arg_t *args,
                      VkShaderModule shader, uint32_t grid) {
    if (k->bindings) {
        TRY(descriptors(c, d, k, args));
    }
    VkPipelineLayoutCreateInfo li = {.sType = ST_PIPELINE_LAYOUT_CREATE_INFO,
                                     .setLayoutCount = k->bindings ? 1 : 0,
                                     .pSetLayouts = k->bindings ? &d->set_layout : NULL};
    VkPipelineLayout layout;
    if (vk.vkCreatePipelineLayout(c->device, &li, NULL, &layout))
        return SILEX_GPU_ERR_DEVICE_FAULT;
    d->layout = layout;
    VkComputePipelineCreateInfo pi = {.sType = ST_COMPUTE_PIPELINE_CREATE_INFO,
                                      .stage = {.sType = ST_PIPELINE_SHADER_STAGE_CREATE_INFO,
                                                .stage = SHADER_STAGE_COMPUTE_BIT,
                                                .module = shader,
                                                .pName = k->name},
                                      .layout = layout,
                                      .basePipelineIndex = -1};
    VkPipeline pipeline;
    if (vk.vkCreateComputePipelines(c->device, NULL, 1, &pi, NULL, &pipeline))
        return SILEX_GPU_ERR_DEVICE_FAULT;
    d->pipeline = pipeline;
    if (!begin(c, &d->work))
        return SILEX_GPU_ERR_DEVICE_FAULT;
    VkCommandBuffer cmd = d->work.cmd;
    vk.vkCmdBindPipeline(cmd, PIPELINE_BIND_POINT_COMPUTE, pipeline);
    if (k->bindings)
        vk.vkCmdBindDescriptorSets(cmd, PIPELINE_BIND_POINT_COMPUTE, layout, 0, 1, &d->set, 0,
                                   NULL);
    barrier(cmd, HOST, COMPUTE, HOST_WRITE, SHADER_READ | SHADER_WRITE);
    vk.vkCmdDispatch(cmd, grid, 1, 1);
    barrier(cmd, COMPUTE, HOST, SHADER_WRITE, HOST_READ);
    return 0;
}
static Status launch(silex_gpu_session_t s, silex_gpu_stream_t t, silex_gpu_kernel_t kernel,
                     const silex_gpu_launch_desc_t *desc, const silex_gpu_arg_t *args,
                     uint32_t count) {
    TRY(validate_stream(s, t));
    TRY(CHECK_HANDLE(kernel, Kernel, s.id));
    Context *c = &resources[s.id].ctx;
    Resource *r = resources + kernel.id;
    const Signature *k = r->entry;
    if (!desc || (count && !args))
        return SILEX_GPU_ERR_INVALID_ARG;
    if (count > 64 || count != k->count || !desc->grid_x ||
        desc->grid_x > c->limits.maxComputeWorkGroupCount[0] || desc->grid_y != 1 ||
        desc->grid_z != 1 || desc->block_x != k->local || desc->block_y != 1 ||
        desc->block_z != 1 || desc->shared_mem_bytes || desc->flags)
        return BAD_LAUNCH;
    TRY(validate_args(s.id, k, args));
    Dispatch d = {0};
    Status status = prepare(c, &d, k, args, resources[r->parent].program->shader, desc->grid_x);
    if (!status) {
        TRY(submit(s.id, &d.work));
    }
    for (uint32_t i = 0; i < k->bindings; i++)
        if (d.staging[i].mapped) {
            memset(d.staging[i].mapped, 0, 8);
            if (cache_sync(c, &d.staging[i], true))
                return poison(s.id);
        }
    if (d.work.pool)
        vk.vkDestroyCommandPool(c->device, d.work.pool, NULL);
    if (d.pipeline)
        vk.vkDestroyPipeline(c->device, d.pipeline, NULL);
    if (d.layout)
        vk.vkDestroyPipelineLayout(c->device, d.layout, NULL);
    if (d.pool)
        vk.vkDestroyDescriptorPool(c->device, d.pool, NULL);
    if (d.set_layout)
        vk.vkDestroyDescriptorSetLayout(c->device, d.set_layout, NULL);
    for (uint32_t i = 0; i < k->bindings; i++)
        if (d.staging[i].mapped)
            release(c, &d.staging[i]);
    return status;
}
static silex_gpu_status_t attest(silex_gpu_session_t s, const uint8_t *nonce, uint64_t n,
                                 uint8_t *report, uint64_t cap, uint64_t *len) {
    if (!len || (report && ranges_overlap(report, cap, len, sizeof(*len))) ||
        (nonce && ranges_overlap(nonce, n, len, sizeof(*len))))
        return SILEX_GPU_ERR_INVALID_ARG;
    *len = 0;
    if ((cap && !report) || cap > UINTPTR_MAX - (uintptr_t)report ||
        (nonce && ranges_overlap(nonce, n, report, cap)))
        return SILEX_GPU_ERR_INVALID_ARG;
    if (!nonce || n != 32 || n > UINTPTR_MAX - (uintptr_t)nonce)
        return SILEX_GPU_ERR_INVALID_ARG;
    TRY(validate_session(s));
    return SILEX_GPU_ERR_ATTESTATION_REQUIRED;
}
/* Public calls hold this mutex from output validation through publication.
 * Internal helpers call only unlocked helpers. */
static pthread_mutex_t runtime_lock = PTHREAD_MUTEX_INITIALIZER;

silex_gpu_status_t silex_gpu_session_activate_confidential(
    silex_gpu_session_t s, const silex_gpu_cc_policy_t *policy) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t status = !initialized ? SILEX_GPU_ERR_NOT_INITIALIZED
                                : !policy ? SILEX_GPU_ERR_INVALID_ARG
                                          : validate_session(s);
    pthread_mutex_unlock(&runtime_lock);
    return status ? status : SILEX_GPU_ERR_ATTESTATION_REQUIRED;
}

silex_gpu_status_t silex_gpu_rt_init(uint32_t version) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = rt_init(version);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

void silex_gpu_rt_shutdown(void) {
    pthread_mutex_lock(&runtime_lock);
    rt_shutdown();
    pthread_mutex_unlock(&runtime_lock);
}

silex_gpu_status_t silex_gpu_session_open(uint32_t mode, uint32_t protection, uint32_t ordinal,
                                          silex_gpu_session_t *out) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = session_open(mode, protection, ordinal, out);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_session_close(silex_gpu_session_t s) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = session_close(s);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_stream_create(silex_gpu_session_t s, silex_gpu_stream_t *out) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = stream_create(s, out);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_stream_destroy(silex_gpu_session_t s, silex_gpu_stream_t stream) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = stream_destroy(s, stream);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_buffer_alloc(silex_gpu_session_t s, uint64_t n, uint32_t protection,
                                          silex_gpu_buffer_t *out) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = buffer_alloc(s, n, protection, out);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_buffer_free(silex_gpu_session_t s, silex_gpu_buffer_t buf) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = buffer_free(s, buf);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_transfer(silex_gpu_session_t s, silex_gpu_stream_t stream,
                                      silex_gpu_buffer_t buf, uint64_t offset, void *host,
                                      uint64_t host_len, uint64_t n, uint32_t direction,
                                      uint32_t protection, uint64_t *done) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result =
        transfer(s, stream, buf, offset, host, host_len, n, direction, protection, done);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_module_load(silex_gpu_session_t s, uint32_t format,
                                         const uint8_t *bytes, uint64_t n,
                                         silex_gpu_module_t *out) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = module_load(s, format, bytes, n, out);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_module_unload(silex_gpu_session_t s, silex_gpu_module_t m) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = module_unload(s, m);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_kernel_get(silex_gpu_session_t s, silex_gpu_module_t m,
                                        const char *name, uint64_t n, silex_gpu_kernel_t *out) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = kernel_get(s, m, name, n, out);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_stream_sync(silex_gpu_session_t s, silex_gpu_stream_t stream) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = stream_sync(s, stream);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_buffer_wipe(silex_gpu_session_t s, silex_gpu_stream_t stream,
                                         silex_gpu_buffer_t buf) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = buffer_wipe(s, stream, buf);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_launch(silex_gpu_session_t s, silex_gpu_stream_t stream,
                                    silex_gpu_kernel_t kernel, const silex_gpu_launch_desc_t *d,
                                    const silex_gpu_arg_t *args, uint32_t count) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = launch(s, stream, kernel, d, args, count);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}

silex_gpu_status_t silex_gpu_attest(silex_gpu_session_t s, const uint8_t *nonce, uint64_t n,
                                    uint8_t *report, uint64_t cap, uint64_t *len) {
    pthread_mutex_lock(&runtime_lock);
    silex_gpu_status_t result = attest(s, nonce, n, report, cap, len);
    pthread_mutex_unlock(&runtime_lock);
    return result;
}
