/*
 * Project: ARGUS->Secure Storage Sanitization Framework
 * Purpose: A cybersecurity utility for securely erasing Linux block devices.
 * Description: Implements object-oriented principles (Strategy pattern, RAII, Composition)
 *              to perform secure data wiping with post-write verification.
 * Authors:syed awais ali,areesha,mujtaba najam,bisma iman
 * Date: [Date]
 *
 * This was our first time working with raw Linux block devices in C++.
 * The main idea was to apply OOP properly not just wrap everything in a
 * class and call it done, but actually think about what each class owns
 * and what it's responsible for.
 */

#include <iostream>
// std::all_of — I use this in ZeroWipe::verifySample to check that
// every byte in a buffer is 0x00 after wiping. Much cleaner than a raw loop.
#include <algorithm>

// isspace() — needed in the trim() utility function to strip whitespace
// from strings read out of sysfs files. Without this, model names
// come back with trailing spaces and break comparisons.
#include <cctype>

// errno — the global error code set by system calls when they fail.
// strerror(errno) turns the number into a human-readable message.
// I need this after open(), write(), fsync(), and pread() failures.
#include <cerrno>

// chrono — the modern C++ way to measure elapsed time.
// I use steady_clock here because it doesn't jump around if the
// system clock gets adjusted mid-wipe (unlike time()).
#include <chrono>

// uint64_t, size_t, off_t — fixed-width types so the code behaves
// the same on 32-bit and 64-bit systems. Really important when
// dealing with large disk sizes that overflow a plain int.
#include <cstdint>

// memset and memcpy — I use memset to zero-fill buffers in ZeroWipe,
// and memcpy to pack uint64_t random values into the buffer in RandomWipe.
// Could do this with loops but these are faster and more readable.
#include <cstring>

// time(), localtime_r(), strftime() — old C-style time functions.
// we use these for generating timestamp strings in the certificate.
// The modern <chrono> doesn't give me easy formatted strings so
// we still need this header for the output side.
#include <ctime>

// opendir(), readdir(), closedir() — POSIX directory reading API.
// we use this to scan /sys/block and list block devices exposed by the kernel.
// No lsblk dependency this way, which might not be installed everywhere.
#include <dirent.h>

// open(), O_RDWR, O_SYNC — file control flags for opening block devices.
// O_RDWR because I need to write during the wipe and read back during
// verification. O_SYNC to bypass the page cache so writes go to hardware.
#include <fcntl.h>

// ifstream, ofstream — for reading sysfs attributes (/sys/block/.../size)
// and writing the JSON certificate file at the end.
#include <fstream>

// setw, setfill, fixed, setprecision, left — output formatting tools.
// The progress bar and summary table both need these to align columns properly.
#include <iomanip>
// unique_ptr, make_unique — smart pointers for managing the WipeMethod
// strategy object. This way I don't have to worry about deleting it manually
// if an exception gets thrown partway through the wipe.
#include <memory>

// mt19937_64, random_device — Mersenne Twister RNG for generating
// pseudorandom wipe data and for picking random sample offsets during
// verification. Not cryptographic, but good enough for data obscuration.
#include <random>

// ostringstream — we use this to build the JSON certificate string before
// writing it to a file. Easier than concatenating raw strings.
#include <sstream>

// runtime_error — the base class for my custom exception hierarchy.
// Having a domain-specific exception tree makes it much easier to catch
// specific failure categories instead of just catching everything blindly.
#include <stdexcept>

// string — used everywhere. No explanation needed, but I'm including
// it explicitly rather than relying on it coming in through another header.
#include <string>

// read(), write(), pread(), fsync(), close(), geteuid() the POSIX
// system call interface. These are the actual Linux kernel calls that
// do the real work of writing to block devices and flushing buffers.
#include <unistd.h>

// vector used for drive lists, write buffers, and verification sample buffers.
// Much safer than raw arrays since it manages its own memory.
#include <vector>

using namespace std;

// 64 KB chunks — large enough to be efficient on spinning disks and SSDs,
// small enough that we get frequent progress updates. I tried smaller sizes
// but the progress bar was too jumpy.
constexpr size_t CHUNK_SZ = 64 * 1024;

// 64 verification samples — enough to catch a failed wipe on any
// reasonably sized drive without spending too much time on readback.
// Sampling is a deliberate tradeoff: reading the whole drive back
// would double the total wipe time for no meaningful gain.
constexpr int MAX_SAMPLES = 64;

// Utility namespace — stateless helper functions
//
// I decided to use a namespace here instead of a class with static methods.
// These functions don't have any state to manage and there's no reason to
// instantiate them as objects. A namespace groups them cleanly without
// the overhead of pretending they belong to some made-up class.

namespace Utility {

// Check if a string starts with a given prefix.
// I use rfind(..., 0) here which searches only at position 0 —
// this is a common C++ idiom that avoids having to import anything extra.
bool startsWith(const string& s, const string& prefix) {
    return s.rfind(prefix, 0) == 0;
}

// Strip leading and trailing whitespace from a string.
// Sysfs files like /sys/block/sda/device/model often have trailing
// newlines or spaces that would break string comparisons if not removed.
string trim(string s) {
    // Using a lambda here so I can cast to unsigned char safely —
    // isspace() on a plain signed char is undefined behavior for
    // values above 127, which can appear in device model strings.
    auto isSpace = [](unsigned char c) { return isspace(c) != 0; };
    while (!s.empty() && isSpace(static_cast<unsigned char>(s.back()))) s.pop_back();
    while (!s.empty() && isSpace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    return s;
}

// Read a single line from a text file and trim it.
// I use this to read sysfs attributes like device size and model name.
// Returns "unknown" if the file doesn't exist or can't be read —
// this avoids exceptions bubbling up from routine sysfs reads.
string readTextFile(const string& path) {
    ifstream f(path);
    string line;
    if (f && getline(f, line)) return trim(line);
    return "unknown";
}

// Generate an ISO 8601 timestamp string for the certificate (e.g. 2026-06-16T14:22:11).
// localtime_r is the thread-safe version of localtime — I'm using it
// even though this program is single-threaded, because it's good practice.
string nowStamp() {
    time_t now = time(nullptr);
    tm local{};
    localtime_r(&now, &local);
    char buf[32] = {};
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &local);
    return buf;
}

// Generate a compact date string (YYYYMMDD) for use in certificate filenames.
// Keeping this separate from nowStamp() because the two have different formats
// and I didn't want to add format parameters to a simple helper.
string dateStamp() {
    time_t now = time(nullptr);
    tm local{};
    localtime_r(&now, &local);
    char buf[16] = {};
    strftime(buf, sizeof(buf), "%Y%m%d", &local);
    return buf;
}

// Escape a string for safe embedding in a JSON file.
// Without this, device model names or paths containing backslashes or
// quotes would silently corrupt the JSON output. I handle the full set
// of JSON escape sequences here, including control characters below 0x20.
string jsonEscape(const string& s) {
    ostringstream out;
    for (unsigned char uc : s) {
        char c = static_cast<char>(uc);
        switch (c) {
            case '\\': out << "\\\\"; break;
            case '"':  out << "\\\""; break;
            case '\b': out << "\\b";  break;
            case '\f': out << "\\f";  break;
            case '\n': out << "\\n";  break;
            case '\r': out << "\\r";  break;
            case '\t': out << "\\t";  break;
            default:
                // Control characters that don't have a named escape
                // get encoded as \uXXXX unicode escapes per the JSON spec.
                if (uc < 0x20) {
                    out << "\\u"
                        << hex << uppercase << setw(4) << setfill('0')
                        << static_cast<int>(uc)
                        << nouppercase << dec << setfill(' ');
                } else {
                    out << c;
                }
        }
    }
    return out.str();
}

// Convert a byte count to a human-readable GB or TB string.
// Using 1e9 (SI, decimal) rather than 1024^3 (binary GiB) because
// that's how drive manufacturers report sizes, so the numbers match
// what's printed on the drive's label.
string formatBytes(long long bytes) {
    double gb = bytes / 1e9;
    ostringstream out;
    if (gb >= 1000.0) out << fixed << setprecision(2) << gb / 1000.0 << " TB";
    else              out << fixed << setprecision(1) << gb           << " GB";
    return out.str();
}

} // namespace Utility

// Exception hierarchy — domain-specific error types
//
// we wanted specific exception types instead of throwing raw runtime_errors
// everywhere. This way the catch blocks at the top level can distinguish
// between a device problem, a wipe failure, and a certificate write error,
// without having to parse error message strings.
//
// The `using ArgusException::ArgusException` line in each subclass just
// inherits the parent constructor so I don't have to rewrite it three times.

// Base class for all Argus errors. Inherits from runtime_error so it
// fits naturally into standard C++ exception handling.
class ArgusException : public runtime_error {
public:
    explicit ArgusException(const string& msg) : runtime_error(msg) {}
};

// Thrown when something goes wrong with device detection or access —
// for example, /sys/block is unreadable or the selected device doesn't exist.
class DeviceException : public ArgusException {
public:
    using ArgusException::ArgusException;
};

// Thrown when the wipe itself fails — write errors, fsync failures,
// or when post-wipe verification doesn't pass.
class WipeException : public ArgusException {
public:
    using ArgusException::ArgusException;
};

// Thrown when the JSON certificate can't be written to disk.
// Separating this lets the caller decide whether a certificate failure
// should be treated as a fatal error or just a warning.
class CertificateException : public ArgusException {
public:
    using ArgusException::ArgusException;
};

// ScopedFd — RAII wrapper for a POSIX file descriptor
//
// The problem with raw file descriptors is that if an exception gets thrown
// partway through a wipe, the fd never gets closed. RAII solves this by
// tying the close() call to the object's destructor, which runs automatically
// when the object goes out of scope — even if an exception is in flight.
//
// I deleted the copy constructor and copy assignment operator because copying
// a file descriptor doesn't make sense here — two objects closing the same
// fd would be a double-close bug.

class ScopedFd {
    int fd_;
public:
    explicit ScopedFd(int fd) : fd_(fd) {}

    // Destructor closes the fd automatically — this is the whole point of RAII.
    ~ScopedFd() { if (fd_ >= 0) close(fd_); }

    // Accessor so other code can pass the raw fd to system calls.
    int get() const { return fd_; }

    // No copying allowed — an fd should only have one owner.
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
};

// Device — represents a single block device
//
// This is a pure data class. It stores path, model name, and size —
// nothing more. I removed the default constructor on purpose so that
// a Device object can never exist in an uninitialised state. Every Device
// must be constructed with real data.

class Device {
private:
    string path_;       // e.g. /dev/sdb
    string model_;      // e.g. "Samsung SSD 870 EVO"
    long long sizeBytes_; // total capacity in bytes

public:
    // Constructor uses an initializer list and std::move for the strings
    // to avoid unnecessary copies when constructing from temporaries.
    Device(string path, string model, long long sizeBytes)
        : path_(move(path)), model_(move(model)), sizeBytes_(sizeBytes) {}

    // Returning by const reference avoids copying the strings on every access.
    const string& path()      const { return path_; }
    const string& model()     const { return model_; }
    long long     sizeBytes() const { return sizeBytes_; }
};

// WipeResult — immutable record of a completed wipe operation
//
// Once a wipe finishes, I don't want anything to be able to change the
// result after the fact. Making this immutable (constructor-only, no setters)
// ensures the certificate always reflects what actually happened.

class WipeResult {
private:
    bool        success_;
    bool        verified_;
    long long   bytesWritten_;
    int         durationSeconds_;
    double      averageSpeed_;
    string      methodName_;
    string      verificationMode_;
    string      startTime_;
    string      endTime_;

public:
    // All fields are set at construction time. There are no setters.
    // This is what "immutable value object" means in practice.
    WipeResult(bool        success,
               bool        verified,
               long long   bytesWritten,
               int         durationSeconds,
               double      averageSpeed,
               string      methodName,
               string      verificationMode,
               string      startTime,
               string      endTime)
        : success_(success),
          verified_(verified),
          bytesWritten_(bytesWritten),
          durationSeconds_(durationSeconds),
          averageSpeed_(averageSpeed),
          methodName_(move(methodName)),
          verificationMode_(move(verificationMode)),
          startTime_(move(startTime)),
          endTime_(move(endTime)) {}

    // Read-only accessors — no mutation allowed after construction.
    bool        success()          const { return success_; }
    bool        verified()         const { return verified_; }
    long long   bytesWritten()     const { return bytesWritten_; }
    int         durationSeconds()  const { return durationSeconds_; }
    double      averageSpeed()     const { return averageSpeed_; }
    const string& methodName()        const { return methodName_; }
    const string& verificationMode()  const { return verificationMode_; }
    const string& startTime()         const { return startTime_; }
    const string& endTime()           const { return endTime_; }
};

// DriveScanner — discovers and validates block devices
//
// I read directly from /sys/block instead of running lsblk or fdisk because:
// 1. Those tools might not be installed on a minimal system.
// 2. Their output format isn't stable across versions.
// 3. Reading sysfs directly gives me exactly the fields I need.
//
// The mounted-device check also covers partitions (/dev/sda1, /dev/sda2, etc.)
// not just the base device (/dev/sda). This was a real safety bug in earlier
// versions — you could wipe a disk whose partitions were still mounted.

class DriveScanner {
private:

    // Build the list of partition nodes that belong to a given block device.
    // For /dev/sda, this returns ["/dev/sda", "/dev/sda1", "/dev/sda2", ...].
    // We need to check all of them when deciding if the device is mounted.
    static vector<string> partitionNodes(const string& blockName) {
        vector<string> nodes;

        // Always include the base device itself.
        nodes.push_back("/dev/" + blockName);

        // Open the sysfs directory for this block device and look for
        // entries whose names start with the same base name — those are
        // the partition entries (sda1, sda2, etc.).
        DIR* dir = opendir(("/sys/block/" + blockName).c_str());
        if (!dir) return nodes; // No partitions found — just return the base device.

        while (auto* entry = readdir(dir)) {
            string name = entry->d_name;
            if (name == "." || name == "..") continue;

            // A partition entry starts with the same name as the parent device
            // but is not identical to it (e.g. "sda1" starts with "sda" but != "sda").
            if (Utility::startsWith(name, blockName) && name != blockName) {
                nodes.push_back("/dev/" + name);
            }
        }

        closedir(dir);

        // Sort and deduplicate just in case sysfs gives us anything unexpected.
        sort(nodes.begin(), nodes.end());
        nodes.erase(unique(nodes.begin(), nodes.end()), nodes.end());
        return nodes;
    }

    // Check if a specific device node (e.g. /dev/sda1) appears in /proc/mounts.
    // /proc/mounts is the kernel's live view of all currently mounted filesystems.
    // I check for node + space to avoid matching /dev/sda when /dev/sdab is mounted.
    static bool nodeMounted(const string& node) {
        ifstream mounts("/proc/mounts");
        string line;
        while (getline(mounts, line)) {
            if (Utility::startsWith(line, node + " ")) return true;
        }
        return false;
    }

public:

    // Scan /sys/block and return a list of real physical block devices.
    // Filters out loop devices, RAM disks, optical drives, zram, device-mapper
    // volumes, and software RAID arrays — we only want actual storage drives.
    vector<Device> detect() const {
        vector<Device> devices;

        DIR* dir = opendir("/sys/block");
        if (!dir) throw DeviceException("Cannot open /sys/block");

        try {
            while (auto* entry = readdir(dir)) {
                string name = entry->d_name;

                // Skip hidden entries (. and ..)
                if (name.empty() || name[0] == '.') continue;

                // Filter out virtual/non-physical block device types.
                // loop* = loopback files, ram* = RAM disks, sr* = optical drives,
                // zram* = compressed RAM, dm-* = device mapper, md* = software RAID.
                if (Utility::startsWith(name, "loop")) continue;
                if (Utility::startsWith(name, "ram"))  continue;
                if (Utility::startsWith(name, "sr"))   continue;
                if (Utility::startsWith(name, "zram")) continue;
                if (Utility::startsWith(name, "dm-"))  continue;
                if (Utility::startsWith(name, "md"))   continue;

                string base = "/sys/block/" + name;

                // Read the device size from sysfs. The kernel reports size in
                // 512-byte sectors, so multiply by 512 to get bytes.
                // Skip devices that report zero size — they're usually not real.
                long long sizeBytes = 0;
                try {
                    string sizeSectors = Utility::readTextFile(base + "/size");
                    if (sizeSectors != "unknown") sizeBytes = stoll(sizeSectors) * 512LL;
                } catch (...) {
                    sizeBytes = 0;
                }
                if (sizeBytes <= 0) continue;

                // Read the model name. Falls back to the device name (e.g. "sda")
                // if the model isn't exposed in sysfs (common for some USB drives).
                string model = Utility::readTextFile(base + "/device/model");
                if (model == "unknown") model = name;

                devices.emplace_back("/dev/" + name, model, sizeBytes);
            }
        } catch (...) {
            // Close the directory before rethrowing, otherwise we leak the handle.
            closedir(dir);
            throw;
        }

        closedir(dir);
        return devices;
    }

    // Check whether any partition of this device is currently mounted.
    // We check the base device AND all its partitions — a disk with a mounted
    // partition is just as dangerous to wipe as if the base device itself is mounted.
    bool isMounted(const Device& device) const {
        // Extract "sda" from "/dev/sda"
        string blockName = device.path().substr(device.path().find_last_of('/') + 1);
        for (const auto& node : partitionNodes(blockName)) {
            if (nodeMounted(node)) return true;
        }
        return false;
    }
};

// WipeMethod — abstract base class for wipe strategies (Strategy Pattern)
//
// This is the core OOP design of the project. Instead of having WipeEngine
// ask "which method is selected?" and branch on that, I use polymorphism:
// WipeEngine works entirely through this interface and doesn't need to know
// whether it's running ZeroWipe or RandomWipe.
//
// Adding a new wipe method (e.g. DoD 5220.22-M) only requires creating a
// new subclass — WipeEngine doesn't change at all. That's the Open/Closed
// Principle in practice.

class WipeMethod {
protected:

    // Read exactly `size` bytes from file descriptor `fd` at absolute offset `offset`.
    // I use pread() instead of lseek() + read() because pread() is atomic with
    // respect to the file position — it doesn't disturb the current seek position,
    // which matters when we're reading random samples scattered across a large disk.
    static bool readExactAt(int fd, void* data, size_t size, off_t offset) {
        size_t total = 0;
        char* buf = static_cast<char*>(data);
        while (total < size) {
            ssize_t got = pread(fd, buf + total, size - total,
                                offset + static_cast<off_t>(total));
            if (got < 0) {
                // EINTR means the syscall was interrupted by a signal.
                // The correct response is to retry immediately.
                if (errno == EINTR) continue;
                return false;
            }
            // got == 0 means we hit the end of the device unexpectedly.
            if (got == 0) return false;
            total += static_cast<size_t>(got);
        }
        return true;
    }

    // Subclasses implement this to define what a "passing" verification sample looks like.
    // For ZeroWipe, every byte must be 0x00. For RandomWipe, it's an entropy sanity check.
    virtual bool verifySample(const char* buffer, size_t size) const = 0;

public:
    virtual ~WipeMethod() = default;

    // Fill a buffer with the pattern for this wipe method.
    virtual void fill(char* buffer, size_t size) = 0;

    // Human-readable name of this method, used in the certificate and summary.
    virtual string name() const = 0;

    // Description of how verification is performed, also used in the certificate.
    virtual string verificationMode() const = 0;

    // Sample-based verification: instead of reading back the entire drive
    // (which would double the wipe time), we read up to MAX_SAMPLES random
    // chunks and check each one passes verifySample().
    //
    // The sample offsets are chosen randomly using mt19937_64 so we get
    // good coverage without a predictable pattern.
    bool verify(int fd, const Device& device) const {
        const size_t sampleSize = static_cast<size_t>(
            min<long long>(CHUNK_SZ, device.sizeBytes()));
        if (sampleSize == 0) return false;

        long long totalChunks = device.sizeBytes() / static_cast<long long>(sampleSize);
        if (totalChunks <= 0) totalChunks = 1;

        // Don't try to sample more chunks than exist on the device.
        int samples = static_cast<int>(min<long long>(MAX_SAMPLES, totalChunks));

        // Seed the RNG from hardware entropy for unpredictable sample positions.
        mt19937_64 rng(random_device{}());
        vector<char> buf(sampleSize);

        for (int i = 0; i < samples; ++i) {
            // Pick a random chunk index, then convert to a byte offset.
            long long idx = totalChunks == 1
                ? 0
                : static_cast<long long>(rng() % static_cast<uint64_t>(totalChunks));
            off_t offset = static_cast<off_t>(idx * static_cast<long long>(sampleSize));

            if (!readExactAt(fd, buf.data(), buf.size(), offset)) return false;

            // Let the subclass decide if this sample looks correct.
            if (!verifySample(buf.data(), buf.size())) return false;
        }

        return true;
    }
};

// ZeroWipe — overwrites every byte with 0x00
//
// The simplest and most verifiable wipe method. After writing, we can read
// back any sample and confirm it's all zeros. This is deterministic and
// quick to verify.

class ZeroWipe : public WipeMethod {
protected:
    // Every byte in the sample must be 0x00. std::all_of makes this a one-liner.
    bool verifySample(const char* buffer, size_t size) const override {
        return all_of(buffer, buffer + size, [](char c) { return c == 0x00; });
    }

public:
    // memset is the fastest way to zero a buffer — the compiler often
    // optimises it to SIMD instructions automatically.
    void fill(char* buffer, size_t size) override {
        memset(buffer, 0x00, size);
    }

    string name()             const override { return "zero"; }
    string verificationMode() const override { return "exact zero-readback"; }
};

// RandomWipe — overwrites with pseudorandom data from mt19937_64
//
// Good for obscuring data from casual inspection. Note that mt19937 is NOT
// a cryptographically secure RNG — true forensic-grade wiping would need
// /dev/urandom or an AES-CTR stream. For this project's scope it's appropriate.
//
// Verification for random wipe is a sanity check only: we confirm that
// the samples are readable and contain at least some non-zero bytes.
// We can't verify the exact random pattern because we didn't save the seed.

class RandomWipe : public WipeMethod {
private:
    // Each RandomWipe instance gets its own RNG seeded from hardware entropy.
    mt19937_64 rng_;

protected:
    // For random wipe, we just check that the sample isn't all zeros.
    // A disk full of zeros after a "random" wipe would be suspicious.
    // This doesn't prove the wipe was random, just that something was written.
    bool verifySample(const char* buffer, size_t size) const override {
        int nonZero = 0;
        for (size_t i = 0; i < size; ++i) {
            if (buffer[i] != 0) ++nonZero;
        }
        return nonZero > 0;
    }

public:
    // Seed from hardware entropy at construction time.
    RandomWipe() : rng_(random_device{}()) {}

    // Pack the buffer with 64-bit random values. The loop handles chunks of
    // sizeof(uint64_t) at a time, then the tail block handles any leftover bytes
    // that don't fill a full 8-byte value.
    void fill(char* buffer, size_t size) override {
        size_t off = 0;
        while (off + sizeof(uint64_t) <= size) {
            uint64_t v = rng_();
            memcpy(buffer + off, &v, sizeof(v));
            off += sizeof(v);
        }
        // Handle the remaining bytes that don't fill a full uint64_t.
        if (off < size) {
            uint64_t v = rng_();
            memcpy(buffer + off, &v, size - off);
        }
    }

    string name()             const override { return "random"; }
    string verificationMode() const override { return "entropy sanity check"; }
};

// ConsoleUI namespace — terminal output helpers
//
// I kept this as a namespace rather than a class because these functions
// don't share any state — they just print to stdout. There's no reason
// to instantiate a "ConsoleUI object".

namespace ConsoleUI {

// Print an updating progress bar on a single terminal line using \r.
// The bar is 50 characters wide, showing '#' for completed and '-' for remaining.
// Speed and ETA are computed from the bytes written and elapsed time passed in.
inline void updateProgress(long long done, long long total, double speedMBps) {
    int pct    = total > 0 ? static_cast<int>(100.0 * done / total) : 0;
    int filled = pct / 2; // Each '#' represents 2 percent.

    // ETA in seconds: remaining bytes divided by current speed in bytes/sec.
    // We suppress the ETA if speed is too low to get a meaningful estimate.
    int etaSecs = (speedMBps > 0.1 && total > done)
        ? static_cast<int>((total - done) / 1e6 / speedMBps)
        : 0;

    // \r moves the cursor to the start of the line so each update overwrites the last.
    cout << "\r  [";
    for (int i = 0; i < 50; ++i) cout << (i < filled ? '#' : '-');
    cout << "] " << setw(3) << pct << "%"
         << "  " << fixed << setprecision(1) << speedMBps << " MB/s"
         << "  ETA " << etaSecs / 60 << ":" << setfill('0') << setw(2) << etaSecs % 60
         << setfill(' ') << "   ";
    cout.flush();
}

// Print a final status message after the progress bar, with padding to
// overwrite any leftover characters from the last progress update.
inline void finishProgress(const string& msg) {
    cout << "\r  " << msg << string(40, ' ') << "\n";
}

} // namespace ConsoleUI

// AppConfig — parsed command-line arguments
//
// I used a struct here instead of a class because this is just a data
// container with no invariants to protect. The parse() function is a
// static factory method that returns a fully initialised AppConfig.

struct AppConfig {
    string targetDevice;           // from --device, empty means interactive selection
    string methodName{"zero"};    // from --method, defaults to zero fill
    bool   autoYes{false};        // from --yes, skips confirmation prompts
    bool   help{false};           // from --help, prints usage and exits

    // Parse command-line arguments into an AppConfig.
    // Throws DeviceException for unknown flags so the caller can handle it cleanly.
    static AppConfig parse(int argc, char* argv[]) {
        AppConfig cfg;
        for (int i = 1; i < argc; ++i) {
            string arg = argv[i];
            if (arg == "--help")   { cfg.help = true; continue; }
            if (arg == "--yes")    { cfg.autoYes = true; continue; }
            if (arg == "--device" && i + 1 < argc) { cfg.targetDevice = argv[++i]; continue; }
            if (arg == "--method" && i + 1 < argc) { cfg.methodName   = argv[++i]; continue; }
            throw DeviceException("Unknown option: " + arg);
        }
        return cfg;
    }
};

// CertificateWriter — generates a JSON wipe report
//
// After a successful wipe, we write a certificate file documenting what
// happened: which device, which method, how long it took, and whether
// verification passed. The filename includes the device name and a Unix
// timestamp to avoid overwriting reports from previous runs.

class CertificateWriter {
public:
    void write(const Device& device, const WipeResult& result) const {
        // Extract "sdb" from "/dev/sdb" for use in the filename.
        string devName = device.path();
        size_t lastSlash = devName.find_last_of('/');
        if (lastSlash != string::npos) devName = devName.substr(lastSlash + 1);

        // time(nullptr) gives seconds since epoch — good enough for unique filenames
        // as long as we're not wiping the same device twice in the same second.
        string filename = "argus_report_" + devName + "_" + to_string(time(nullptr)) + ".json";

        // Build the JSON string in memory before opening the file.
        // If string construction fails for some reason, we haven't created a partial file.
        ostringstream json;
        json << "{\n"
             << "  \"device\": \""            << Utility::jsonEscape(device.path())              << "\",\n"
             << "  \"model\": \""             << Utility::jsonEscape(device.model())             << "\",\n"
             << "  \"size_bytes\": "          << device.sizeBytes()                              << ",\n"
             << "  \"wipe_method\": \""       << Utility::jsonEscape(result.methodName())        << "\",\n"
             << "  \"verification_mode\": \"" << Utility::jsonEscape(result.verificationMode())  << "\",\n"
             << "  \"start_time\": \""        << Utility::jsonEscape(result.startTime())         << "\",\n"
             << "  \"end_time\": \""          << Utility::jsonEscape(result.endTime())           << "\",\n"
             << "  \"duration_seconds\": "    << result.durationSeconds()                        << ",\n"
             << "  \"avg_speed_mbs\": "       << fixed << setprecision(2) << result.averageSpeed() << ",\n"
             << "  \"bytes_written\": "       << result.bytesWritten()                          << ",\n"
             << "  \"verified\": "            << (result.verified() ? "true" : "false")         << ",\n"
             << "  \"status\": \""            << (result.success()  ? "complete" : "incomplete") << "\"\n"
             << "}\n";

        ofstream out(filename);
        if (!out) throw CertificateException("Could not write certificate: " + filename);
        out << json.str();
        cout << "  Certificate written: " << filename << "\n";
    }
};

// WipeEngine — executes the physical wipe operation
//
// This class delegates the actual data pattern and verification logic
// to whichever WipeMethod was injected at call time. WipeEngine has no
// idea whether it's writing zeros or random data — it just asks the
// strategy to fill each buffer, writes it, and lets the strategy verify.
//
// This is the practical benefit of the Strategy Pattern: if we add a
// DoD 5220.22-M method later, WipeEngine doesn't change at all.

class WipeEngine {
private:

    // Write all `size` bytes to the file descriptor, handling short writes.
    // write() is not guaranteed to write everything in one call — it can return
    // less than requested, especially on block devices. The loop retries until
    // all bytes are written or a real error occurs.
    static bool writeAll(int fd, const char* data, size_t size) {
        size_t total = 0;
        while (total < size) {
            ssize_t wrote = ::write(fd, data + total, size - total);
            if (wrote < 0) {
                // EINTR: interrupted by a signal, safe to retry.
                if (errno == EINTR) continue;
                return false; // Real write error.
            }
            if (wrote == 0) return false; // Shouldn't happen on a block device.
            total += static_cast<size_t>(wrote);
        }
        return true;
    }

public:

    // Run the full wipe-and-verify cycle on the given device using the given method.
    // Opens the device, writes the pattern, flushes to hardware, verifies, then returns
    // an immutable WipeResult. Throws WipeException on any failure.
    WipeResult run(const Device& device, WipeMethod& method) const {
        const long long total = device.sizeBytes();
        if (total <= 0) throw WipeException("Invalid device size");

        vector<char> buffer(CHUNK_SZ);

        // O_RDWR: we need write access for the wipe and read access for verification.
        // O_SYNC: bypass the kernel page cache — every write goes directly to the
        // device. Without this, the kernel might buffer writes and we could
        // "verify" data that hasn't actually been flushed to storage yet.
        int rawFd = open(device.path().c_str(), O_RDWR | O_SYNC);
        if (rawFd < 0) throw WipeException(string("Cannot open device: ") + strerror(errno));

        // Hand the raw fd to ScopedFd — it will close it when this scope exits,
        // even if an exception is thrown mid-wipe.
        ScopedFd fd(rawFd);

        string startTime = Utility::nowStamp();
        auto   start     = chrono::steady_clock::now();
        long long written = 0;

        // Write the device from start to finish in CHUNK_SZ blocks.
        // The last chunk is likely smaller than CHUNK_SZ, so we calculate
        // exactly how many bytes remain each iteration.
        while (written < total) {
            size_t toWrite = static_cast<size_t>(
                min<long long>(static_cast<long long>(buffer.size()), total - written));

            // Ask the strategy to fill this buffer with its specific pattern.
            // WipeEngine doesn't know or care what that pattern is.
            method.fill(buffer.data(), toWrite);

            if (!writeAll(fd.get(), buffer.data(), toWrite)) {
                throw WipeException(string("Write failed at byte ")
                    + to_string(written) + ": " + strerror(errno));
            }

            written += static_cast<long long>(toWrite);

            // Calculate current throughput and update the progress bar.
            double elapsed = chrono::duration<double>(chrono::steady_clock::now() - start).count();
            double speed   = elapsed > 0.0 ? (written / 1e6) / elapsed : 0.0;
            ConsoleUI::updateProgress(written, total, speed);
        }

        // fsync() flushes any data still sitting in kernel or drive buffers
        // to physical storage. Even with O_SYNC, calling fsync() explicitly
        // guarantees everything is on disk before we start reading back for
        // verification. Without this, verification might read stale cached data.
        if (fsync(fd.get()) == -1) {
            throw WipeException("fsync failed: " + string(strerror(errno)));
        }

        // Let the WipeMethod strategy verify its own work.
        // ZeroWipe checks for all zeros. RandomWipe does an entropy sanity check.
        bool verified = method.verify(fd.get(), device);
        if (!verified) {
            throw WipeException("Post-wipe verification failed on " + device.path());
        }

        // Final throughput: total bytes written divided by total elapsed time.
        // This is the true average, not an average of per-chunk speeds.
        double elapsed  = chrono::duration<double>(chrono::steady_clock::now() - start).count();
        double avgSpeed = elapsed > 0.0 ? (written / 1e6) / elapsed : 0.0;

        ConsoleUI::finishProgress("Wipe complete. Verified.");

        // Construct and return the immutable result record.
        return WipeResult(
            true,  // success
            true,  // verified
            written,
            static_cast<int>(elapsed),
            avgSpeed,
            method.name(),
            method.verificationMode(),
            startTime,
            Utility::nowStamp()
        );
    }
};

// ArgusApp — the main application coordinator
//
// This class uses composition: it holds a DriveScanner, WipeEngine, and
// CertificateWriter as member objects. It's responsible for tying them
// together into a working application flow.
//
// I tried to keep each private method focused on one thing — the UI helpers
// (help, status, printDrives, confirm, warningBox, summary) handle output,
// while the main run() method handles the overall control flow.

class ArgusApp {
private:
    // Composition: ArgusApp owns these objects and delegates work to them.
    DriveScanner    scanner_;
    WipeEngine      engine_;
    CertificateWriter writer_;

    // Print usage information and exit cleanly.
    static void help() {
        cout << "\n  ARGUS - Secure Storage Sanitization Framework\n\n"
             << "  Usage: sudo ./argus [options]\n\n"
             << "  Options:\n"
             << "    --device <path>   target device, e.g. /dev/sdb\n"
             << "    --method <name>   zero (default) or random\n"
             << "    --yes             skip confirmation prompts\n"
             << "    --help            show this message\n";
    }

    // Print a [+] status line — used for progress checkpoints during startup.
    static void status(const string& msg) {
        cout << "  [+] " << msg << "\n";
    }

    // Print the drive selection table.
    static void printDrives(const vector<Device>& drives) {
        cout << "\n  Detected drives:\n\n";
        cout << "  " << left << setw(4) << "#" << setw(12) << "Path"
             << setw(22) << "Model" << "Size\n";
        cout << "  " << string(54, '-') << "\n";
        for (size_t i = 0; i < drives.size(); ++i) {
            cout << "  [" << i + 1 << "] "
                 << left << setw(12) << drives[i].path()
                 << setw(22) << drives[i].model().substr(0, 20)
                 << Utility::formatBytes(drives[i].sizeBytes()) << "\n";
        }
    }

    // Either find the drive specified by --device, or prompt the user to pick one.
    // Throws DeviceException if the specified device isn't in the detected list,
    // or if the user enters an out-of-range number.
    static Device chooseDrive(const vector<Device>& drives, const string& target) {
        if (!target.empty()) {
            for (const auto& d : drives) {
                if (d.path() == target) return d;
            }
            throw DeviceException("Device not found: " + target);
        }

        printDrives(drives);
        cout << "\n  Enter number: ";
        int choice = 0;
        cin >> choice;
        if (!cin || choice < 1 || choice > static_cast<int>(drives.size())) {
            throw DeviceException("Invalid selection");
        }
        return drives[static_cast<size_t>(choice - 1)];
    }

    // Two-step confirmation: the user must type the device path and then "YES".
    // This makes it very hard to wipe the wrong device by accident.
    static bool confirm(const Device& d) {
        cout << "\n  Type the device path to confirm (" << d.path() << "): ";
        string first;
        cin >> first;
        if (first != d.path()) return false;

        cout << "  Type YES (uppercase) to begin: ";
        string second;
        cin >> second;
        return second == "YES";
    }

    // Print the danger warning before asking for confirmation.
    static void warningBox(const Device& d, const string& method) {
        cout << "\n"
             << "  +==========================================+\n"
             << "  |   ALL DATA ON THIS DEVICE WILL BE LOST   |\n"
             << "  |          THIS CANNOT BE UNDONE           |\n"
             << "  +==========================================+\n"
             << "\n  Device : " << d.path()
             << "\n  Model  : " << d.model()
             << "\n  Size   : " << Utility::formatBytes(d.sizeBytes())
             << "\n  Method : " << method << "\n";
    }

    // Print the post-wipe summary table using a local lambda for row formatting.
    static void summary(const Device& d, const WipeResult& r) {
        // Lambda to print one row of the summary table.
        auto row = [](const string& label, const string& value) {
            cout << "  | " << left << setw(12) << label << ": "
                 << left << setw(26) << value.substr(0, 25) << "|\n";
        };

        ostringstream avg, dur;
        avg << fixed << setprecision(1) << r.averageSpeed() << " MB/s";
        dur << r.durationSeconds() << " seconds";

        cout << "\n"
             << "  +------------------------------------------+\n"
             << "  |              WIPE SUMMARY                |\n"
             << "  +------------------------------------------+\n";
        row("Device",    d.path());
        row("Model",     d.model());
        row("Size",      Utility::formatBytes(d.sizeBytes()));
        row("Method",    r.methodName());
        row("Duration",  dur.str());
        row("Avg Speed", avg.str());
        row("Bytes",     to_string(r.bytesWritten()));
        row("Verified",  r.verified() ? "YES" : "NO");
        row("Status",    r.success()  ? "Complete" : "Incomplete");
        cout << "  +------------------------------------------+\n\n";
    }

    // Factory method: create the correct WipeMethod subclass based on the name string.
    // Returns a unique_ptr so the caller owns the strategy and it gets deleted automatically.
    unique_ptr<WipeMethod> makeMethod(const string& name) const {
        if (name == "zero")   return make_unique<ZeroWipe>();
        if (name == "random") return make_unique<RandomWipe>();
        throw WipeException("Unknown method: " + name);
    }

public:

    // Main entry point — parses arguments, orchestrates the full wipe flow,
    // and returns an exit code (0 = success, 1 = failure).
    int run(int argc, char* argv[]) {
        AppConfig cfg;
        try {
            cfg = AppConfig::parse(argc, argv);
        } catch (const exception& e) {
            cerr << "  [!] " << e.what() << "\n";
            return 1;
        }

        if (cfg.help) { help(); return 0; }

        // Block devices require root access — check before doing anything else.
        if (geteuid() != 0) {
            cerr << "  [!] Needs root. Run: sudo ./argus\n";
            return 1;
        }
        status("Running as root");

        // Scan for available physical block devices.
        vector<Device> drives;
        try {
            drives = scanner_.detect();
        } catch (const exception& e) {
            cerr << "  [!] " << e.what() << "\n";
            return 1;
        }

        if (drives.empty()) {
            cerr << "  [!] No drives found in /sys/block.\n";
            return 1;
        }
        status("Found " + to_string(drives.size()) + " drive(s)");

        // Validate method name early so we fail fast before involving the user.
        if (cfg.methodName != "zero" && cfg.methodName != "random") {
            cerr << "  [!] Unknown method: '" << cfg.methodName << "'. Use zero or random.\n";
            return 1;
        }

        try {
            Device selected = chooseDrive(drives, cfg.targetDevice);
            status("Selected: " + selected.path() + " (" + Utility::formatBytes(selected.sizeBytes()) + ")");

            // Refuse to wipe a mounted device — this is a critical safety check.
            if (scanner_.isMounted(selected)) {
                cerr << "  [!] " << selected.path() << " is mounted. Unmount it first.\n";
                return 1;
            }
            status("Not mounted");
            status("Method: " + cfg.methodName);

            warningBox(selected, cfg.methodName);

            // --yes skips the confirmation prompt (useful for scripting).
            if (!cfg.autoYes && !confirm(selected)) {
                cout << "  Aborted.\n";
                return 0;
            }

            cout << "\n  Starting...\n\n";

            // Create the strategy object and pass it to the engine.
            // WipeEngine works through the WipeMethod interface — no type checking here.
            auto method = makeMethod(cfg.methodName);
            WipeResult result = engine_.run(selected, *method);

            summary(selected, result);
            writer_.write(selected, result);

            cout << "\n  Done. Device has been securely erased.\n";
            return 0;

        } catch (const exception& e) {
            cerr << "\n  [!] " << e.what() << "\n";
            return 1;
        }
    }
};

// Keep main() minimal — its only job is to create the app object and hand off.
// All real logic lives inside ArgusApp::run().
int main(int argc, char* argv[]) {
    ArgusApp app;
    return app.run(argc, argv);
}
