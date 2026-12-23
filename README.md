# halfexec

halfexec is a small userland ELF loader for Linux x64, written in FASM. It runs another program without asking the kernel to `execve` it. It reads the target file, maps it into memory by itself, builds a fresh stack and jumps to the entry point.

This is the companion code for the tmp.0ut article at https://tmpout.sh/5/13.html

Check also [halfshelf](https://github.com/guitmz/halfshelf) and [phork](https://github.com/guitmz/phork)

## What it can run

* Static binaries, both classic and PIE
* Dynamic binaries that use an interpreter like `ld.so`
* Binaries built without libc, in C or plain assembly
* Real world tools such as busybox

Fixed address (ET_EXEC) programs may land on top of the loader. A tiny trampoline is copied to scratch memory first and maps the target from there.

As an extra over `execve`, halfexec applies simple relocations and sets up TLS for programs without an interpreter. Programs with a libc do this themselves, but tiny ones without startup code can rely on it.

## Limits

* Only RELATIVE and IRELATIVE relocations are handled for PIE files without an interpreter
* `/proc/self/exe` points to halfexec, so library paths using `$ORIGIN` do not work
* Linux x64 only

## Build

You need `fasm`, and `gcc` plus `busybox` for the tests.

```sh
make
```

## Usage

```sh
./halfexec /path/to/program [args...]
```

The target receives its own path as `argv[0]`, followed by any extra arguments.

Set `HALFEXEC_DEBUG=1` to print what the loader is doing.

```sh
HALFEXEC_DEBUG=1 ./halfexec /bin/true
```

A dynamic program, loaded together with its interpreter

![Debug output for a dynamic program](screenshots/dynamic.png)

A static program with a fixed address, started through the trampoline

![Debug output for a static program](screenshots/static.png)

## Tests

```sh
make run
```

This builds sample programs into `/tmp` and runs each one through halfexec, checking the exit code. Pass `DEBUG=1` to see loader output. Use `make inspect` to view the ELF type of each sample and `make clean` to remove everything.

## Layout

* `halfexec.asm` is the main loader
* `utils.inc` holds syscall numbers, constants and structures
* `runtime/` holds the loader stages for validation, relocation, interpreter loading, stack setup, the trampoline and data
* `tests/` holds the sample programs
