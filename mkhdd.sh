if [[ $(which syslinux) == "" ]]; then
    echo "You need to install syslinux"
    exit 1
fi

SYSLINUX_FILES="/usr/lib/syslinux/bios"
if ! [[ -f "${SYSLINUX_FILES}/mboot.c32" ]]; then
    echo "You need to edit the SYSLINUX_FILES variable of this script" \
	 "to point to where the syslinux boot files are located."
    exit 1
fi

ARCH=i386
BUILD_TYPE=Debug

if [[ ${1,,} == "release" || ${2,,} == "release" ]]; then
    BUILD_TYPE=Release
elif [[ ${1,,} == "reldbginfo" || ${2,,} == "reldbginfo" ]]; then
    BUILD_TYPE=RelWithDebInfo
fi

if [[ $1 == "amd64" || $2 == "amd64" ]]; then
    ARCH=amd64
fi

BUILDDIR="build-$ARCH-${BUILD_TYPE,,}"

cd "$(dirname "$0")"
cd $BUILDDIR
mkdir -p hdd
SYSLINUXCFG=hdd/syslinux.cfg
cat <<EOF > $SYSLINUXCFG
DEFAULT neptune
SERIAL 0 115200
PROMPT 0
TIMEOUT 300
UI menu.c32
EOF
echo "MENU TITLE Neptune OS $ARCH ${BUILD_TYPE}" >> $SYSLINUXCFG
cat <<EOF >> $SYSLINUXCFG
MENU COLOR border       30;44   #40ffffff #a0000000 std
MENU COLOR title        1;36;44 #9033ccff #a0000000 std
MENU COLOR sel          7;37;40 #e0ffffff #20ffffff all
MENU COLOR unsel        37;44   #50ffffff #a0000000 std
MENU COLOR help         37;40   #c0ffffff #a0000000 std
MENU COLOR timeout_msg  37;40   #80ffffff #00000000 std
MENU COLOR timeout      1;37;40 #c0ffffff #00000000 std
MENU COLOR msg07        37;40   #90ffffff #a0000000 std
MENU COLOR tabmsg       31;40   #30ffffff #00000000 std

LABEL neptune
EOF
echo "    MENU LABEL Neptune OS $ARCH ${BUILD_TYPE}" >> $SYSLINUXCFG
cat <<EOF >> $SYSLINUXCFG
    KERNEL mboot.c32
    APPEND kernel --- ntos
EOF

IMG="disk.img"
SPARE_MB=128
ROOTFS_KB=$(du -sk rootfs | cut -f1)
SIZE_MB=$(((ROOTFS_KB + 1023) / 1024 + SPARE_MB))

dd if=/dev/zero of="$IMG" bs=1M count=$SIZE_MB status=progress

PART_START=2048
PART_OFFSET=$(($PART_START * 512))
NSECTORS=$(($SIZE_MB * 2048))
LAST_SECTOR=$(($NSECTORS - 1))
PART_SECTORS=$(($NSECTORS - $PART_START))

printf "o\nn\np\n1\n$PART_START\n$LAST_SECTORS\nt\nc\na\nw\n" > hdd/script

cat hdd/script | fdisk $IMG
mformat -i "${IMG}@@${PART_OFFSET}" -T $PART_SECTORS -F ::
dd if="$SYSLINUX_FILES/mbr.bin" of="$IMG" conv=notrunc
syslinux -t $PART_OFFSET --install "$IMG"

SYSLINUX_FILE_LIST="$SYSLINUX_FILES/mboot.c32 $SYSLINUX_FILES/menu.c32
$SYSLINUX_FILES/libutil.c32 $SYSLINUX_FILES/libcom32.c32"

mcopy -i "${IMG}@@${PART_OFFSET}" rootfs/boot.ini ::
mcopy -i "${IMG}@@${PART_OFFSET}" rootfs/kernel.gz ::kernel
mcopy -i "${IMG}@@${PART_OFFSET}" rootfs/ntos.gz ::ntos
mcopy -i "${IMG}@@${PART_OFFSET}" $SYSLINUXCFG ::syslinux.cfg
for i in $SYSLINUX_FILE_LIST; do
    mcopy -i "${IMG}@@${PART_OFFSET}" $i ::
done
mcopy -s -i "${IMG}@@${PART_OFFSET}" rootfs/NeptuneOS ::/

echo "Done: $IMG created"
