#
# Prebuilt E404 kernel for munch
# Included from device/xiaomi/munch/BoardConfig.mk.
#
# kernel/xiaomi/munch must hold the matching E404 source, because
# qti_kernel_headers generates the UAPI headers from it. The kernel itself
# is not compiled during the ROM build.
#

MUNCH_KERNEL_PATH := device/xiaomi/munch-kernel

TARGET_FORCE_PREBUILT_KERNEL := true
TARGET_PREBUILT_KERNEL := $(MUNCH_KERNEL_PATH)/Image
BOARD_PREBUILT_DTBIMAGE_DIR := $(MUNCH_KERNEL_PATH)/dtb
BOARD_PREBUILT_DTBOIMAGE := $(MUNCH_KERNEL_PATH)/dtbo.img
