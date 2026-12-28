# Default architecture and build type
ARCH=i386
DEFAULT_PLATFORM=pc99
DEFAULT_LANGUAGE=EN_US
BUILD_TYPE=Debug
TOOLCHAIN=llvm
STRIP=llvm-strip
NOSTOP=0
BUILD_FAILED=0

if [[ $TOOLCHAIN != "llvm" ]]; then
    echo "There is a GCC build profile but it is totally untested."
    echo "Use the LLVM toolchain unless you want to try to make GCC work."
    exit 1
fi

args=(${@,,})

if [[ ${args[@]} =~ "release" ]]; then
    BUILD_TYPE=Release
elif [[ ${args[@]} =~ "reldbginfo" ]]; then
    BUILD_TYPE=RelWithDebInfo
fi

if [[ ${args[@]} =~ "amd64" ]]; then
    ARCH=amd64
fi

if [[ ${args[@]} =~ "arm64" ]]; then
    ARCH=arm64
fi

if [[ ${args[@]} =~ "nostop" ]]; then
    NOSTOP=1
fi

if [[ ${ARCH} == "i386" ]]; then
    SEL4_ARCH=ia32
    RTLIB_ARCH=i386
    MC_COMPILER_ARCH=i686
    ELF_TRIPLE=i686-pc-linux-gnu
    PE_TRIPLE=i686-pc-windows-msvc
    OUTPUT_TARGET=elf32-i386
    LINKER_EMULATION=elf_i386
elif [[ ${ARCH} == "amd64" ]]; then
    SEL4_ARCH=x86_64
    RTLIB_ARCH=x86_64
    MC_COMPILER_ARCH=x86_64
    ELF_TRIPLE=x86_64-pc-linux-gnu
    PE_TRIPLE=x86_64-pc-windows-msvc
    OUTPUT_TARGET=elf64-x86-64
    LINKER_EMULATION=elf_x86_64
elif [[ ${ARCH} == "arm64" ]]; then
    SEL4_ARCH=aarch64
    RTLIB_ARCH=aarch64
    MC_COMPILER_ARCH=x86_64
    ELF_TRIPLE=aarch64-elf
    PE_TRIPLE=aarch64-pc-windows-msvc
    DEFAULT_PLATFORM=rockpro64
    OUTPUT_TARGET=elf64-aarch64
    LINKER_EMULATION=aarch64elf
else
    echo "Unsupported arch ${ARCH}"
    exit 1
fi

PLATFORM=${PLATFORM:=$DEFAULT_PLATFORM}
I18N_LANG=${I18N_LANG:=$DEFAULT_LANGUAGE}

BUILDDIR="build-$ARCH-${BUILD_TYPE,,}"

function build_failed
{
    BUILD_FAILED=1
    if (( ! $NOSTOP )); then
	echo "#################################"
	echo "         Build failed."
	echo "#################################"
	exit 1
    fi
}

echo
echo "####################################################"
echo "     Building ${BUILD_TYPE} version for ${ARCH}"
echo "####################################################"

cd "$(dirname "$0")"
RTLIB=$(echo ${PWD}/compiler-rt/libclang_rt.builtins-${RTLIB_ARCH}.a)

mkdir -p $BUILDDIR/{host,ntos,pe_inc,ntdll,wdm,ntpsx,base,drivers/linux/{build,install},win32,posix/{psxdll,psxss},initcpio,ndk_lib,ddk_lib,images}

cd $BUILDDIR
PE_INC=$(echo ${PWD}/pe_inc)
SPEC2DEF_PATH=$(echo ${PWD}/host/spec2def/spec2def)
UTF16LE_PATH=$(echo ${PWD}/host/utf16le/utf16le)

# Build spec2def with the native toolchain
cd host
echo
echo "---- Building native targets ----"
echo
cmake ../../tools -G Ninja
ninja

# Build ntos with the ELF toolchain
cd ../ntos
echo
echo "---- Building seL4 kernel and NT Executive ----"
echo
cmake ../../private/ntos \
      -DArch=${ARCH} \
      -DTRIPLE=${ELF_TRIPLE} \
      -DOUTPUT_TARGET=${OUTPUT_TARGET} \
      -DKernelPlatform=${PLATFORM} \
      -DKernelSel4Arch=${SEL4_ARCH} \
      -DCMAKE_TOOLCHAIN_FILE=../../${TOOLCHAIN}-elf.cmake \
      -DCMAKE_BUILD_TYPE=${BUILD_TYPE} \
      -DI18N_LANG=${I18N_LANG} \
      -DSANITIZED_SEL4_INCLUDE_DIR="${PWD}/../../sel4/libsel4/include" \
      -DSANITIZED_SEL4_ARCH_INCLUDE_DIR="${PWD}/../../sel4/libsel4/sel4_arch_include/${SEL4_ARCH}" \
      -DSEL4_GENERATED_HEADERS_DIR=${PWD} \
      -DSTRUCTURES_GEN_H_ORIG=${PWD}/kernel/generated/arch/object/structures_gen.h \
      -DSTRUCTURES_GEN_DIR=${PWD} \
      -DGIT_HEAD_SHA_SHORT="$(git rev-parse --short HEAD)" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
      -G Ninja
ninja all-elf || build_failed
cp rtl/syssvc_gen.h ../pe_inc || build_failed
cp rtl/wdmsvc_gen.h ../pe_inc || build_failed

# For PE targets, we modify how libsel4 retrives the IPC buffer address
# so it does not rely on the thread-local variable __sel4_ipc_buffer. Also,
# for 64-bit PE targets, since the ELF toolchain assumes sizeof(long) == 8
# and the PE toolchain assumes sizeof(long) == 4, we need to modify the
# libsel4 sel4_arch headers to undefine the macro SEL4_INT64_IS_LONG and
# define SEL4_INT64_IS_LONG_LONG. So far this seems to work and produce
# valid seL4 system calls. However we need to be very careful.
cd ../pe_inc
echo
echo "---- Building private PE targets ----"
echo
mkdir -p {kernel,libsel4,sel4_include/sel4,sel4_arch_include/sel4/sel4_arch}
cp ../ntos/structures_gen.h . || build_failed
cp -r ../../sel4/libsel4/include/sel4/* sel4_include/sel4 || build_failed
cp -r ../../sel4/libsel4/sel4_arch_include/$SEL4_ARCH/sel4/sel4_arch/* \
   sel4_arch_include/sel4/sel4_arch || build_failed
cp -r ../ntos/kernel/gen_config kernel || build_failed
for i in gen_config autoconf include arch_include sel4_arch_include; do
    cp -r ../ntos/libsel4/$i libsel4 || build_failed
done
cat <<EOF > sel4_get_ipc_buffer.h
LIBSEL4_INLINE_FUNC seL4_IPCBuffer *seL4_GetIPCBuffer(void)
{
    PCHAR NtTib = (PVOID)NtCurrentTib();
    return (PVOID)(NtTib - NT_TIB_OFFSET);
}
EOF
sed -i '/__sel4_ipc_buffer/d' sel4_include/sel4/functions.h
sed -i '/void seL4_SetIPCBuffer/,/\}/d' sel4_include/sel4/functions.h
sed -i '/LIBSEL4_INLINE_FUNC seL4_IPCBuffer \*seL4_GetIPCBuffer/,/\}/d' sel4_include/sel4/functions.h
sed -i '/CONFIG_KERNEL_INVOCATION_REPORT_ERROR_IPC/,/#endif/d' sel4_include/sel4/functions.h
sed -i '/#include <sel4\/syscalls.h>/r sel4_get_ipc_buffer.h' sel4_include/sel4/functions.h
cat <<EOF >> sel4_include/sel4/functions.h
LIBSEL4_INLINE_FUNC char seL4_CanPrintError(void)
{
    return 1;
}
EOF
if [[ $ARCH == "amd64" || $ARCH == "arm64" ]]; then
    cat <<EOF > sel4_arch_include/sel4/sel4_arch/simple_types.h
#pragma once

#define SEL4_WORD_IS_UINT64
#define SEL4_INT64_IS_LONG_LONG
EOF
    sed -i '/assert_size_correct(long/d' libsel4/include/interfaces/sel4_client.h || build_failed
    sed -i '/assert_size_correct(seL4_X86_VMAttributes,/d' libsel4/include/interfaces/sel4_client.h || build_failed
    sed -i '/assert_size_correct(seL4_X86_EPT_VMAttributes,/d' libsel4/include/interfaces/sel4_client.h || build_failed
    sed -i '/assert_size_correct(seL4_ARM_VMAttributes,/d' libsel4/include/interfaces/sel4_client.h || build_failed
    sed -i '/assert_size_correct(seL4_VCPUReg,/d' libsel4/include/interfaces/sel4_client.h || build_failed
fi

# Build ntdll.dll with the PE toolchain
cd ../ntdll
cmake ../../private/ntdll \
      -DArch=${ARCH} \
      -DTRIPLE=${PE_TRIPLE} \
      -DKernelPlatform=${PLATFORM} \
      -DKernelSel4Arch=${SEL4_ARCH} \
      -DMC_COMPILER_ARCH=${MC_COMPILER_ARCH} \
      -DCMAKE_TOOLCHAIN_FILE=../../${TOOLCHAIN}-pe.cmake \
      -DCMAKE_BUILD_TYPE=${BUILD_TYPE} \
      -DI18N_LANG=${I18N_LANG} \
      -DSANITIZED_SEL4_INCLUDE_DIR="${PE_INC}/sel4_include" \
      -DSANITIZED_SEL4_ARCH_INCLUDE_DIR="${PE_INC}/sel4_arch_include" \
      -DSEL4_GENERATED_HEADERS_DIR="${PE_INC}" \
      -DSTRUCTURES_GEN_DIR="${PE_INC}" \
      -DSPEC2DEF_PATH=${SPEC2DEF_PATH} \
      -DUTF16LE_PATH=${UTF16LE_PATH} \
      -DGENINC_PATH=${PWD}/../host/geninc/geninc \
      -DGIT_HEAD_SHA_SHORT="$(git rev-parse --short HEAD)" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
      -DSVCGEN_TYPE="--client" \
      -G Ninja
ninja || build_failed
cp ntdll.lib ../ndk_lib || build_failed
cp ntdllp.lib ../ndk_lib || build_failed
echo

# Build wdm.dll with the PE toolchain
cd ../wdm
cmake ../../private/wdm \
      -DArch=${ARCH} \
      -DTRIPLE=${PE_TRIPLE} \
      -DKernelPlatform=${PLATFORM} \
      -DKernelSel4Arch=${SEL4_ARCH} \
      -DMC_COMPILER_ARCH=${MC_COMPILER_ARCH} \
      -DCMAKE_TOOLCHAIN_FILE=../../${TOOLCHAIN}-pe.cmake \
      -DCMAKE_BUILD_TYPE=${BUILD_TYPE} \
      -DI18N_LANG=${I18N_LANG} \
      -DSANITIZED_SEL4_INCLUDE_DIR="${PE_INC}/sel4_include" \
      -DSANITIZED_SEL4_ARCH_INCLUDE_DIR="${PE_INC}/sel4_arch_include" \
      -DSEL4_GENERATED_HEADERS_DIR="${PE_INC}" \
      -DSTRUCTURES_GEN_DIR="${PE_INC}" \
      -DSPEC2DEF_PATH=${SPEC2DEF_PATH} \
      -DUTF16LE_PATH=${UTF16LE_PATH} \
      -DGENINC_PATH=${PWD}/../host/geninc/geninc \
      -DNDK_LIB_PATH=${PWD}/../ndk_lib \
      -DGEN_INC_DIR=${PWD}/../ntdll \
      -DGIT_HEAD_SHA_SHORT="$(git rev-parse --short HEAD)" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
      -DSVCGEN_TYPE="--client" \
      -G Ninja
ninja || build_failed
cp wdm.lib ../ddk_lib || build_failed

# Build libntpsx.a with the ELF toolchain. Note for ntpsx, even though it is an ELF target,
# we use the modified sel4_include headers so the seL4 IPC buffer address is obtained from
# the NtCurrentTib() call, rather than from a thread-local variable.
echo
echo "---- Building NT Posix shim library ----"
echo
cd ../ntpsx
cp ../ntos/structures_gen.h . || build_failed
cp ../ntos/rtl/syssvc_gen.h . || build_failed
cp ../ntos/rtl/wdmsvc_gen.h . || build_failed
cmake ../../private/ntpsx \
      -DArch=${ARCH} \
      -DTRIPLE=${ELF_TRIPLE} \
      -DKernelPlatform=${PLATFORM} \
      -DKernelSel4Arch=${SEL4_ARCH} \
      -DCMAKE_TOOLCHAIN_FILE=../../${TOOLCHAIN}-elf.cmake \
      -DCMAKE_BUILD_TYPE=${BUILD_TYPE} \
      -DI18N_LANG=${I18N_LANG} \
      -DSANITIZED_SEL4_INCLUDE_DIR="${PE_INC}/sel4_include" \
      -DSANITIZED_SEL4_ARCH_INCLUDE_DIR="${PWD}/../../sel4/libsel4/sel4_arch_include/${SEL4_ARCH}" \
      -DSEL4_GENERATED_HEADERS_DIR="${PWD}/../ntos" \
      -DSTRUCTURES_GEN_DIR="${PWD}" \
      -DGIT_HEAD_SHA_SHORT="$(git rev-parse --short HEAD)" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
      -DSVCGEN_TYPE="--utf8_client" \
      -G Ninja
ninja || build_failed

# Build drivers with the PE toolchain
cd ../drivers
echo
echo "---- Building drivers ----"
echo
cmake ../../drivers \
      -DArch=${ARCH} \
      -DTRIPLE=${PE_TRIPLE} \
      -DMC_COMPILER_ARCH=${MC_COMPILER_ARCH} \
      -DCMAKE_TOOLCHAIN_FILE=../../${TOOLCHAIN}-pe.cmake \
      -DCMAKE_BUILD_TYPE=${BUILD_TYPE} \
      -DI18N_LANG=${I18N_LANG} \
      -DNDK_LIB_PATH=${PWD}/../ndk_lib \
      -DDDK_LIB_PATH=${PWD}/../ddk_lib \
      -DSPEC2DEF_PATH=${SPEC2DEF_PATH} \
      -DUTF16LE_PATH=${UTF16LE_PATH} \
      -DGIT_HEAD_SHA_SHORT="$(git rev-parse --short HEAD)" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
      -G Ninja
ninja || build_failed

# Build base NT clients with the PE toolchain
cd ../base
echo
echo "---- Building base NT clients ----"
echo
cmake ../../base \
      -DArch=${ARCH} \
      -DTRIPLE=${PE_TRIPLE} \
      -DMC_COMPILER_ARCH=${MC_COMPILER_ARCH} \
      -DCMAKE_TOOLCHAIN_FILE=../../${TOOLCHAIN}-pe.cmake \
      -DCMAKE_BUILD_TYPE=${BUILD_TYPE} \
      -DI18N_LANG=${I18N_LANG} \
      -DNDK_LIB_PATH=${PWD}/../ndk_lib \
      -DSPEC2DEF_PATH=${SPEC2DEF_PATH} \
      -DUTF16LE_PATH=${UTF16LE_PATH} \
      -DGIT_HEAD_SHA_SHORT="$(git rev-parse --short HEAD)" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
      -G Ninja
ninja || build_failed
cp sm/smlib/smdll.lib ../ndk_lib || build_failed
cp csr/csrlib/csrdll.lib ../ndk_lib || build_failed
cp csr/csrsrv/csrsrv.lib ../ndk_lib || build_failed

# Build Win32 subsystem with the PE toolchain
cd ../win32
echo
echo "---- Building Win32 subsystem ----"
echo
cmake ../../win32 \
      -DArch=${ARCH} \
      -DTRIPLE=${PE_TRIPLE} \
      -DMC_COMPILER_ARCH=${MC_COMPILER_ARCH} \
      -DCMAKE_TOOLCHAIN_FILE=../../${TOOLCHAIN}-pe.cmake \
      -DCMAKE_BUILD_TYPE=${BUILD_TYPE} \
      -DI18N_LANG=${I18N_LANG} \
      -DNDK_LIB_PATH=${PWD}/../ndk_lib \
      -DDDK_LIB_PATH=${PWD}/../ddk_lib \
      -DSPEC2DEF_PATH=${SPEC2DEF_PATH} \
      -DUTF16LE_PATH=${UTF16LE_PATH} \
      -DGIT_HEAD_SHA_SHORT="$(git rev-parse --short HEAD)" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
      -G Ninja
ninja || build_failed

# Build the Posix subsystem DLL using the ELF toolchain
cd ../posix/psxdll
echo
echo "---- Building Posix subsystem DLL ----"
echo
cmake ../../../posix/psxdll \
      -DTRIPLE=${ELF_TRIPLE} \
      -DCMAKE_TOOLCHAIN_FILE=../../${TOOLCHAIN}-elf.cmake \
      -DCMAKE_BUILD_TYPE=${BUILD_TYPE} \
      -DI18N_LANG=${I18N_LANG} \
      -DNTPSX_LIB_PATH=${PWD}/../../ntpsx \
      -DRTLIB_PATH=${RTLIB} \
      -DGIT_HEAD_SHA_SHORT="$(git rev-parse --short HEAD)" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
      -G Ninja
ninja || build_failed

# Build the Posix subsystem server using the PE toolchain
cd ../psxss
echo
echo "---- Building Posix subsystem server ----"
echo
cmake ../../../posix/psxss \
      -DTRIPLE=${PE_TRIPLE} \
      -DMC_COMPILER_ARCH=${MC_COMPILER_ARCH} \
      -DCMAKE_TOOLCHAIN_FILE=../../${TOOLCHAIN}-pe.cmake \
      -DCMAKE_BUILD_TYPE=${BUILD_TYPE} \
      -DI18N_LANG=${I18N_LANG} \
      -DNDK_LIB_PATH=${PWD}/../../ndk_lib \
      -DUTF16LE_PATH=${UTF16LE_PATH} \
      -DGIT_HEAD_SHA_SHORT="$(git rev-parse --short HEAD)" \
      -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
      -G Ninja
ninja || build_failed

# Build the LINkable Userspace eXtension (or "LINUX", yes, really. Bite me
# if you will.) drivers
cd ../../drivers/linux
echo
echo "---- Building linkable userspace extension drivers ----"
echo
LNX_BUILD="$PWD/build"
LNX_INSTALL="$PWD/install"
LNX_SRCDIR=../../../drivers/linux
LNX_MAKEOPTS="ARCH=ntos LLVM=1 CLANG_TARGET_FLAGS=${ELF_TRIPLE}"
cp $LNX_SRCDIR/arch/ntos/configs/defconfig $LNX_BUILD/.config
if [[ $BUILD_TYPE != "Release" ]]; then
   cat $LNX_SRCDIR/arch/ntos/configs/defconfig.debug >> $LNX_BUILD/.config
fi
make -C $LNX_SRCDIR O=$LNX_BUILD $LNX_MAKEOPTS INSTALL_MOD_PATH=$LNX_INSTALL \
     -j$(nproc) olddefconfig all compile_commands.json modules_install || build_failed
mv $LNX_BUILD/vmlinux $LNX_BUILD/lnxdrv.elf || build_failed
LNX_VERSION="$(make -s -C $LNX_SRCDIR O=$LNX_BUILD $LNX_MAKEOPTS kernelrelease)"
LNX_MODDIR="$LNX_INSTALL/lib/modules/$LNX_VERSION"

# Build initcpio
echo
echo "---- Building INITCPIO ----"
echo
cd ../../initcpio
PE_COPY_LIST='ntdll/ntdll.dll wdm/wdm.dll'
BASE_COPY_LIST='sm/smss/smss.exe ntcmd/ntcmd.exe'
DRIVER_COPY_LIST='base/pnp/pnp.sys bus/acpi/acpi.sys bus/pci/pci.sys
input/kbdclass/kbdclass.sys storage/class/classpnp/classpnp.sys
storage/class/disk/disk.sys storage/partmgr/partmgr.sys storage/mountmgr/mountmgr.sys
storage/port/storport/storport.sys storage/miniport/storahci/storahci.sys
storage/miniport/stornvme/stornvme.sys filesystems/fatfs/fatfs.sys
usb/usbhci/usbhci.sys lib/lnxdrv/lnxdrv.sys linux/build/lnxdrv.elf'
BOOT_FW_COPY_LIST=''
if [[ "${ARCH}" == "i386" || "${ARCH}" == "amd64" ]]; then
    DRIVER_COPY_LIST+=' input/i8042prt/i8042prt.sys storage/fdc/fdc.sys'
fi
BOOT_LNXDRV_COPY_LIST='modules.alias modules.dep
kernel/drivers/usb/common/usb-common.ko kernel/drivers/usb/core/usbcore.ko
kernel/drivers/usb/host/xhci-hcd.ko kernel/drivers/usb/host/xhci-pci.ko
kernel/drivers/usb/host/ehci-hcd.ko kernel/drivers/usb/host/ehci-pci.ko'
for i in ${PE_COPY_LIST}; do
    cp ../$i . || build_failed
done
for i in ${BASE_COPY_LIST}; do
    cp ../base/$i . || build_failed
done
for i in ${DRIVER_COPY_LIST}; do
    cp ../drivers/$i . || build_failed
done
for i in ${BOOT_LNXDRV_COPY_LIST}; do
    cp $LNX_MODDIR/$i . || build_failed
done
for i in ${BOOT_FW_COPY_LIST}; do
    for j in $(ls ../../drivers/linux-firmware/$i); do
	cp $j . || build_failed
    done
done
# HACKHACK: We move the amdgpu PCI ID entries to the front of modules.alias file
# so it will be matched before radeon
grep 'd0000.*amdgpu' $LNX_MODDIR/modules.alias > modules.alias
grep -v 'd0000.*amdgpu' $LNX_MODDIR/modules.alias >> modules.alias
$STRIP --strip-debug lnxdrv.elf *.ko

cat <<'EOF' > drivers.ini || build_failed
; Boot driver configuration loaded by smss.exe from \??\BootModules.
;
; [Service.<name>] declares a boot driver service whose image is
; \??\BootModules\<name>.sys.
;   ImagePath         Optional image path (default \??\BootModules\<name>.sys).
;   Match             Comma-separated device instance, hardware, or compatible IDs.
;   LoadIntoBusDriver 0 or 1.
;   Parameter.<name>  REG_DWORD:<value>, REG_SZ:<value>, or
;                     REG_MULTI_SZ:<comma-separated values>.
;
; [Class.<name>] declares a device class.
;   ClassName, ClassGuid, Match, LowerFilters, UpperFilters.

[Service.fatfs]

[Service.pnp]
Match = HTREE\ROOT\0

[Service.acpi]
Match = ROOT\ACPI\0

[Service.pci]
Match = *PNP0A03, *PNP0A08, PCI\CC_0604, CC_0607

[Service.fdc]
Match = *PNP0700, FDC\GENERIC_FLOPPY_DRIVE

[Service.i8042prt]
Match = *PNP0303

[Service.kbdclass]
Parameter.ConnectMultiplePorts = REG_DWORD:1

[Service.storahci]
Match = PCI\CC_0106
Parameter.BusType = REG_DWORD:0xb

[Service.stornvme]
Match = PCI\CC_010802
Parameter.BusType = REG_DWORD:0x11

[Service.disk]
Match = GenDisk
LoadIntoBusDriver = 1

[Service.partmgr]
Match = STORAGE\Volume
LoadIntoBusDriver = 1

[Service.mountmgr]

[Service.lnxdrv]
Parameter.DriverExtensionImage = REG_SZ:\??\BootModules\lnxdrv.elf
Parameter.ModulesAliasDatabase = REG_SZ:\??\BootModules\modules.alias
Parameter.ModulesDepDatabase = REG_SZ:\??\BootModules\modules.dep
Parameter.ModuleSearchPath = REG_SZ:\??\BootModules;\SystemRoot\drivers\lnxdrv
Parameter.FirmwareSearchPath = REG_SZ:\??\BootModules;\SystemRoot\firmware

[Service.usbhci]
Match = PCI\CC_0C03

[Class.Keyboard]
ClassName = Keyboard
ClassGuid = {4D36E96B-E325-11CE-BFC1-08002BE10318}
Match = *PNP0303
UpperFilters = kbdclass

[Class.Disk]
ClassName = Disk
ClassGuid = {4D36E967-E325-11CE-BFC1-08002BE10318}
Match = GenDisk
UpperFilters = partmgr
EOF

{ for i in ${PE_COPY_LIST}; do echo $(basename $i); done } > image-list
{ for i in ${BASE_COPY_LIST}; do echo $(basename $i); done } >> image-list
{ for i in ${DRIVER_COPY_LIST}; do echo $(basename $i); done } >> image-list
{ for i in ${BOOT_LNXDRV_COPY_LIST}; do echo $(basename $i); done } >> image-list
{ for i in ${BOOT_FW_COPY_LIST}; do for j in $(ls ../../drivers/linux-firmware/$i); do echo $(basename $j); done; done } >> image-list
echo drivers.ini >> image-list
cpio -H newc -o < image-list > initcpio || build_failed
llvm-objcopy -I binary -O ${OUTPUT_TARGET} \
	--rename-section .data=initcpio,CONTENTS,ALLOC,LOAD,READONLY,DATA \
	initcpio initcpio.o
if [[ $? == 0 ]]; then
    echo "Success."
else
    build_failed
fi

# Link ntos and initcpio into final ntos image
echo
echo "---- Linking NTOS image ----"
echo
cd ../images
cp ../ntos/kernel-$SEL4_ARCH-$PLATFORM kernel || build_failed
if [[ ${BUILD_TYPE} == Release ]]; then
    LLD_OPTIONS="--gc-sections -O 3"
else
    LLD_OPTIONS=""
fi
ld.lld -m ${LINKER_EMULATION} ${LLD_OPTIONS} ${RTLIB} \
       --allow-multiple-definition \
       -z max-page-size=0x1000 \
       ../ntos/libntos.a \
       ../ntos/rtl/librtl.a \
       ../ntos/dmilib/libdmilib.a \
       ../initcpio/initcpio.o \
       -T ../../private/ntos/ntos.lds \
       -o ntos
if [[ $? == 0 ]]; then
    echo "Success."
else
    build_failed
fi

echo
echo "---- Stripping symbols for ${BUILD_TYPE} build ----"
echo
if [[ ${BUILD_TYPE} == Release ]]; then
    cp kernel kernel-no-strip
    cp ntos ntos-no-strip
    $STRIP kernel && $STRIP ntos
    if [[ $? == 0 ]]; then
	echo "Success."
    fi
else
    $STRIP kernel -o kernel-stripped && $STRIP ntos -o ntos-stripped
    if [[ $? == 0 ]]; then
	echo "Success."
    fi
fi

if [[ ${ARCH} == "arm64" ]]; then
    echo
    echo "---- Generate the final ELF boot image ----"
    echo
    cd ..
    mkdir elfloader
    cd elfloader
    cmake -DKernelArch=arm \
	  -DKernelSel4Arch=${SEL4_ARCH} \
	  -DKernelPlatform=${PLATFORM} \
	  -DTRIPLE=${ELF_TRIPLE} \
	  -DCMAKE_TOOLCHAIN_FILE=../../${TOOLCHAIN}-elf.cmake \
	  -DCMAKE_BUILD_TYPE=${BUILD_TYPE} \
	  -DI18N_LANG=${I18N_LANG} \
	  -DPLATFORM=${PLATFORM} \
	  -DKernelDTBPath=$PWD/../ntos/kernel/kernel.dtb \
	  -DHARDWARE_GEN_PATH=$PWD/../../sel4/tools/hardware_gen.py \
	  -DKERNEL_IMAGE=$PWD/../images/kernel \
	  -DNTOS_IMAGE=$PWD/../images/ntos \
	  -DKERNEL_GEN_CONFIG_DIR=$PWD/../ntos/kernel/gen_config \
	  -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
	  -G Ninja ../../tools/elfloader || build_failed
    ninja bootimg || build_failed
    cp elfloader-bin ../images/bootimg-$SEL4_ARCH-$PLATFORM-${BUILD_TYPE,,}
    if [[ $? == 0 ]]; then
	echo "Success."
    else
	build_failed
    fi
fi

echo
echo "---- Merge compile_commands.json ----"
echo
cd ..
if [[ $(which jq) ]]; then
    jq -s add */compile_commands.json */*/compile_commands.json */*/*/compile_commands.json > compile_commands.json
    rm */compile_commands.json */*/compile_commands.json */*/*/compile_commands.json
    echo "Done."
else
    echo "You'll need to install jq (https://jqlang.github.io/jq)."
fi

echo
echo "---- Preparing root filesystem ----"
echo
rm -rf rootfs
mkdir -p rootfs/NeptuneOS
if [[ ${BUILD_TYPE} == Release ]]; then
    KERNEL=kernel
    NTOS=ntos
else
    KERNEL=kernel-stripped
    NTOS=ntos-stripped
fi
gzip -c images/$KERNEL > rootfs/kernel.gz || build_failed
gzip -c images/$NTOS > rootfs/ntos.gz || build_failed
cat <<'EOF' > rootfs/boot.ini
[NeptuneOS]
SystemRoot=\NeptuneOS
EOF

OS_FILE_LIST="base/umtests/umtests.exe base/csr/csrlib/csrdll.dll
base/csr/csrsrv/csrsrv.dll base/csr/csrss/csrss.exe
base/sm/smlib/smdll.dll drivers/base/null/null.sys drivers/base/beep/beep.sys
drivers/base/mem/mem.sys drivers/base/pvpanic/pvpanic.sys
drivers/net/ethernet/ethernet.sys drivers/video/videoprt/videoprt.sys
drivers/video/intelgpu/intelgpu.sys drivers/video/amdgpu/amdgpu.sys
drivers/video/nvgpu/nvgpu.sys drivers/video/virtio_gpu/virtio_gpu.sys
win32/base/kernel32/kernel32.dll win32/base/basesrv/basesrv.dll
win32/console/condrv/condrv.sys win32/console/conhost/conhost.dll win32/console/cmd/cmd.exe"
for i in $OS_FILE_LIST; do
    mkdir -p "rootfs/NeptuneOS/$(dirname "$i" | cut -f1 -d'/')" || build_failed
    cp "$i" "rootfs/NeptuneOS/$(dirname "$i" | cut -f1 -d'/')/" || build_failed
done

FW_COPY_LIST='rtl_nic radeon amdgpu'
mkdir rootfs/NeptuneOS/firmware
for i in ${FW_COPY_LIST}; do
    cp -r ../drivers/linux-firmware/$i rootfs/NeptuneOS/firmware/ || build_failed
done

# Some firmware files differ only by case. Rename the lowercase variant so
# the rootfs can be placed on case-insensitive filesystems.
declare -A FirmwareFileCounts
while IFS= read -r -d '' FirmwareFile; do
    FirmwareFileKey=${FirmwareFile,,}
    (( ++FirmwareFileCounts[$FirmwareFileKey] ))
done < <(find rootfs/NeptuneOS/firmware -type f -print0)

for FirmwareFileKey in "${!FirmwareFileCounts[@]}"; do
    if (( FirmwareFileCounts[$FirmwareFileKey] > 2 )); then
	echo "More than two firmware files share the case-insensitive name ${FirmwareFileKey}."
	build_failed
    fi
done

while IFS= read -r -d '' FirmwareFile; do
    FirmwareFileKey=${FirmwareFile,,}
    FirmwareFileName=${FirmwareFile##*/}
    FirmwareFileLowerName=${FirmwareFileName,,}
    if (( FirmwareFileCounts[$FirmwareFileKey] == 2 )) &&
       [[ $FirmwareFileName == "$FirmwareFileLowerName" ]]; then
	FirmwareFileDir=${FirmwareFile%/*}
	FirmwareFileTarget=$FirmwareFileDir/_$FirmwareFileName
	if [[ -e $FirmwareFileTarget ]]; then
	    echo "Cannot rename ${FirmwareFile}: ${FirmwareFileTarget} already exists."
	    build_failed
	fi
	mv -- "$FirmwareFile" "$FirmwareFileTarget" || build_failed
    fi
done < <(find rootfs/NeptuneOS/firmware -type f -print0)

cp -r $LNX_MODDIR/kernel rootfs/NeptuneOS/drivers/lnxdrv || build_failed

mkdir -p rootfs/NeptuneOS/config || build_failed

cat <<'EOF' > rootfs/NeptuneOS/config/drivers.ini || build_failed
; Driver configuration loaded by smss.exe from the system root
;
; [Service.<name>] declares a driver service whose image is
; %SystemRoot%\drivers\<name>.sys.
;   ImagePath         Optional image path (default %SystemRoot%\drivers\<name>.sys).
;   Match             Comma-separated device instance, hardware, or compatible IDs.
;   LoadIntoBusDriver 0 or 1.
;   Parameter.<name>  REG_DWORD:<value>, REG_SZ:<value>, or
;                     REG_MULTI_SZ:<comma-separated values>.
;
; [Class.<name>] declares a device class.
;   ClassName, ClassGuid, Match, LowerFilters, UpperFilters.

[Service.null]

[Service.beep]

[Service.condrv]
ImagePath = %SystemRoot%\win32\condrv.sys
Parameter.AllowMultipleInstances = REG_DWORD:1
Parameter.ConhostDllPath = REG_SZ:%SystemRoot%\win32\conhost.dll

[Service.mem]
Parameter.Modules = REG_MULTI_SZ:%SystemRoot%\drivers\lnxdrv\drivers\char\mem.ko

[Service.pvpanic]
Match = PCI\VEN_1B36&DEV_0011

[Service.ethernet]
Match = PCI\CC_0200

[Service.intelgpu]
Match = PCI\VEN_8086&CC_0300

[Service.amdgpu]
Match = PCI\VEN_1002&CC_0300

[Service.nvgpu]
Match = PCI\VEN_10DE&CC_0300

[Service.virtio_gpu]
Match = PCI\VEN_1AF4&CC_0300
EOF

cat <<'EOF' > rootfs/NeptuneOS/config/system.ini || build_failed
; System configuration loaded by smss.exe from the system root.
;
; [SubSystems] populates the Session Manager SubSystems registry key.
;   Required  Comma-separated subsystem names started during boot.
;   Optional  Comma-separated subsystem names that may be loaded later.
;   <name>    Command template: executable followed by subsystem arguments.
;             %SystemRoot% is expanded by SMSS.

[SubSystems]
Required = Windows
Windows = %SystemRoot%\base\csrss.exe ObjectDirectory=\Windows SharedSection=1024,12288,512 ServerDll=basesrv,1 SearchPath=%SystemRoot%\win32 SessionCommand=%SystemRoot%\win32\cmd.exe
EOF

echo
echo "---- Preparing SDK ----"
echo
SDK_DIR="$PWD/sdk"
rm -rf -- "$SDK_DIR" || build_failed
mkdir -p "$SDK_DIR" || build_failed
cp -r ../public "$SDK_DIR" || build_failed
mkdir -p "$SDK_DIR/public/ndk/lib" "$SDK_DIR/public/ddk/lib" \
      "$SDK_DIR/public/sdk/lib" || build_failed
cp -r ndk_lib/. "$SDK_DIR/public/ndk/lib/" || build_failed
cp -r ddk_lib/. "$SDK_DIR/public/ddk/lib/" || build_failed
SDK_LIB_LIST='win32/base/kernel32/kernel32.lib'
for i in ${SDK_LIB_LIST}; do
    cp "$i" "$SDK_DIR/public/sdk/lib/" || build_failed
done

echo "Done."

if (( $BUILD_FAILED )); then
    echo
    echo "####################################"
    echo "           Build failed!"
    echo "####################################"
else
    echo
    echo "####################################"
    echo "         Build successful!"
    echo "####################################"
fi
