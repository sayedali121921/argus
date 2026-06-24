# ARGUS Secure Sanitization Framework

Hey everyone. This is ARGUS, our university OOP project. It's a Linux-native utility written in C++ for securely wiping storage drives.

we built this because we wanted to understand exactly what happens at the hardware level when we delete data, and we wanted to see if we could write something safer and more verifiable than just piping `/dev/zero` into a drive using `dd`.

## How it works
At its core, ARGUS talks directly to Linux block devices. It reads `/sys/block` to figure out what physical drives are plugged into the machine, double-checks `/proc/mounts` to make sure it doesn't accidentally wipe an actively mounted file system, and then opens the target drive using low-level POSIX file descriptors.

It overwrites the drive in 64 KB chunks, forces the operating system to flush its caches to the actual disk platters or NAND flash using `fsync()`, and then randomly samples chunks of the drive to verify that the wipe actually worked. If the verification passes, it saves a JSON certificate to the current directory.

## Architecture and Design

Since this is heavily graded on software engineering principles, I spent a lot of time getting the Object-Oriented design right. I specifically avoided building a monolithic script.

Here is a breakdown of how the code is structured:

* **ArgusApp (Coordinator)**: This is the main class that ties everything together using Composition. It owns the scanner, the wipe engine, and the certificate writer.
* **DriveScanner**: A dedicated class that handles the messy OS-level stuff. It reads through the sysfs virtual file system to find attached drives and parse their actual byte sizes.
* **WipeEngine**: This runs the overwrite loop. It takes a drive and a "WipeMethod" and does the heavy I/O lifting.
* **WipeMethod (Strategy Pattern)**: Instead of hardcoding different wipe algorithms with messy `if/else` blocks, I built an abstract base class. Currently, it has two concrete implementations: `ZeroWipe` and `RandomWipe`. If I ever want to add a complex multi-pass standard later (like DoD 5220.22-M), I just create a new class that inherits from `WipeMethod` without needing to modify the main engine.
* **Value Objects (`Device` and `WipeResult`)**: These classes have zero setters. They are fully immutable once constructed. This completely prevents accidental state changes halfway through a wipe.
* **ScopedFd (RAII)**: Dealing with C-style file descriptors (`open()`, `close()`) in C++ can lead to nasty resource leaks if an exception gets thrown. I wrote a small RAII wrapper class that guarantees the file descriptor is closed when it goes out of scope, no matter what happens.
* **Domain Exceptions**: Instead of throwing generic runtime errors, I built a custom exception hierarchy (`DeviceException`, `WipeException`) so the program can fail gracefully and explain exactly what went wrong.

## Building the Project

You just need a standard Linux environment and `g++` (it uses C++17).

1. Clone the repo and navigate into the folder.
2. Run `make`.
3. The compiled binary will appear in the `bin/` folder.

## Usage

**Warning**: Do not test this on a drive you care about. It completely destroys partition tables and file systems. It cannot be undone.

Because it interacts directly with hardware devices in `/dev/`, you must run it as root:

```bash
sudo ./bin/argus
```

If you don't pass any arguments, it drops you into an interactive menu where you can pick a drive safely. If you want to script it or run it headlessly, you can pass flags:

```bash
sudo ./bin/argus --device /dev/sdb --method random --yes
```

## What I Learned
Honestly, the hardest part wasn't the C++ logic, it was dealing with the Linux kernel's page cache. Initially, my post-wipe verification step was passing even though the data wasn't actually on the drive yet! The OS was caching my writes in memory and just serving them back to me during the read check. I had to learn how to use the `O_SYNC` flag and call `fsync()` explicitly to force the operating system to dump the buffers to the physical hardware before I ran my verification pass.
