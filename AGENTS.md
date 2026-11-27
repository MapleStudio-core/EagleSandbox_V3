# PixelOS - 像素操作系统

## 项目概览
从零构建的 x86 图形化操作系统，非 Unix/Linux 内核。包含完整的引导加载器、内核、文件系统、Shell、网络协议栈和 .fapp 包管理系统。

## 技术栈
- **引导加载器**: NASM 汇编 (16-bit 实模式 + 32-bit 保护模式切换)
- **内核**: C (freestanding, 32-bit protected mode, i386)
- **文件系统**: PFS (Pixel File System) - 自研内存文件系统
- **兼容层**: Python (PyWine - Windows PE32 可执行文件翻译)
- **包格式**: .fapp (ZIP 压缩包 + meta.conf + 自动编译)
- **网络**: IPv4/IPv6 双栈 + RTL8139/E1000/VirtIO 驱动
- **构建**: Python 构建脚本 + NASM + GCC (i386-elf)

## 文件结构
```
boot/
├── boot.asm          # Stage 1 引导扇区 (512 bytes)
└── stage2.asm        # Stage 2 (加载内核, 进入保护模式)
kernel/
├── main.c            # 内核入口 (GDT/IDT/PIC 初始化)
├── vga.c             # VGA 文本模式驱动
├── keyboard.c        # PS/2 键盘驱动
├── memory.c          # 内存管理 + 字符串函数
├── fs.c              # PFS 文件系统 + .fapp 管理
├── process.c         # 进程管理
├── network.c         # 网络栈 (IPv4/IPv6)
└── shell.c           # Shell 命令解释器
include/              # 头文件
python/
├── wine.py           # PyWine Windows 兼容层
├── fapp_handler.py   # .fapp 包处理器
└── create_packages.py # 示例包生成
packages/             # 预编译 .fapp 包
build.py              # 构建脚本
linker.ld             # 内核链接脚本
```

## 构建命令
```bash
# 完整构建 (生成 ISO + 磁盘镜像)
python3 build.py

# 单独汇编引导扇区
nasm -f bin boot/boot.asm -o build/boot.bin
nasm -f bin boot/stage2.asm -o build/stage2.bin

# 编译内核
gcc -m32 -ffreestanding -fno-builtin -fno-stack-protector \
    -nostdlib -nostdinc -O2 -I include -c kernel/*.c

# 链接
ld -m elf_i386 -T linker.ld -o build/kernel.elf build/*.o
objcopy -O binary build/kernel.elf build/kernel.bin
```

## 运行方式
```bash
# QEMU
qemu-system-i386 -fda build/pixelos.img

# Bochs
bochs -f bochsrc.txt
```

## .fapp 包格式
```
my_package.fapp (ZIP)
├── meta.conf       # NAME=, VERSION=, DESCRIPTION=
├── uninstall.txt   # 卸载指令
└── files/          # 文件目录结构
    ├── bin/myapp   # 源码 (C/C++/Python, 自动编译)
    └── etc/myapp.conf
```

## Shell 命令
help, ls, cat, write, rm, mkdir, ps, mem, sysinfo, neofetch,
ipconfig, ping, network, wallpaper, install, uninstall, fapplist,
wine, date, clear, echo, reboot, shutdown
