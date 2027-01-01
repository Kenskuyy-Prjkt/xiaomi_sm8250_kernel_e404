#
# Product side settings for the prebuilt E404 kernel.
#

# E404 is built without PSI, modules, AUDIT, PPP and other options that the
# Android 4.19 base config asks for, so check_vintf would fail the build.
PRODUCT_OTA_ENFORCE_VINTF_KERNEL_REQUIREMENTS := false

# With the check above off, the build no longer knows the kernel version.
# 4.19 cannot use the userfaultfd GC.
PRODUCT_ENABLE_UFFD_GC := false
