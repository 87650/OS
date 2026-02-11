# SovietOS / sasm / sbuild

Самописный стек из трёх компонентов:

- `sasm`: двухпроходный ассемблер собственного синтаксиса в x86 flat binary.
- `SovietOS`: bootloader + 32-bit kernel + shell + подсистемы.
- `sbuild`: сборка бинарников, SovietFS, floppy-образа и запуск QEMU.

## Быстрый старт

```bash
./sbuild os
./sbuild fs
./sbuild image
./sbuild run
```

Для отладки QEMU с GDB:

```bash
./sbuild debug
```

## CLI `sasm`

```bash
python3 sasm.py [опции] <input.sasm>
```

Поддержанные опции:
- `-o <file>`
- `-f bin|hex`
- `-I <path>`
- `-D NAME=VALUE`
- `-v`
- `--map <file>`
- `--dump`

## Структура

- `os/boot/stage1.sasm`
- `os/boot/stage2.sasm`
- `os/kernel/*.sasm`
- `os/shell/svsh.sasm`
- `os/programs/*.sasm`
- `os/data/*`

Собранные артефакты складываются в `build/`.


qemu-system-i386 -drive file=build/sovietos.img,format=raw,if=floppy