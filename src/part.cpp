class WipeMethod {
protected:
    static bool readExactAt(int fd, void* data, size_t size, off_t offset) {
        size_t total = 0;
        char* buf = static_cast<char*>(data);
        while (total < size) {
            ssize_t got = pread(fd, buf + total, size - total, offset + static_cast<off_t>(total));
            if (got < 0) { if (errno == EINTR) continue; return false; }
            if (got == 0) return false;
            total += static_cast<size_t>(got);
        }
        return true;
    }
    virtual bool verifySample(const char* buffer, size_t size) const = 0;

public:
    virtual ~WipeMethod() = default;
    virtual void fill(char* buffer, size_t size) = 0;
    virtual string name() const = 0;
    virtual string verificationMode() const = 0;

    bool verify(int fd, const Device& device) const {
        const size_t sampleSize = static_cast<size_t>(min<long long>(CHUNK_SZ, device.sizeBytes()));
        if (sampleSize == 0) return false;
        long long totalChunks = device.sizeBytes() / static_cast<long long>(sampleSize);
        if (totalChunks <= 0) totalChunks = 1;
        int samples = static_cast<int>(min<long long>(MAX_SAMPLES, totalChunks));
        mt19937_64 rng(random_device{}());
        vector<char> buf(sampleSize);
        for (int i = 0; i < samples; ++i) {
            long long idx = totalChunks == 1 ? 0
                : static_cast<long long>(rng() % static_cast<uint64_t>(totalChunks));
            off_t offset = static_cast<off_t>(idx * static_cast<long long>(sampleSize));
            if (!readExactAt(fd, buf.data(), buf.size(), offset)) return false;
            if (!verifySample(buf.data(), buf.size())) return false;
        }
        return true;
    }
};

class ZeroWipe : public WipeMethod {
protected:
    bool verifySample(const char* buf, size_t size) const override {
        return all_of(buf, buf + size, [](char c) { return c == 0x00; });
    }
public:
    void fill(char* buf, size_t size) override { memset(buf, 0x00, size); }
    string name()             const override { return "zero"; }
    string verificationMode() const override { return "exact zero-readback"; }
};

class RandomWipe : public WipeMethod {
    mt19937_64 rng_;
protected:
    bool verifySample(const char* buf, size_t size) const override {
        int nonZero = 0;
        for (size_t i = 0; i < size; ++i) if (buf[i] != 0) ++nonZero;
        return nonZero > 0;
    }
public:
    RandomWipe() : rng_(random_device{}()) {}
    void fill(char* buf, size_t size) override {
        size_t off = 0;
        while (off + sizeof(uint64_t) <= size) {
            uint64_t v = rng_();
            memcpy(buf + off, &v, sizeof(v));
            off += sizeof(v);
        }
        if (off < size) {
            uint64_t v = rng_();
            memcpy(buf + off, &v, size - off);
        }
    }
    string name()             const override { return "random"; }
    string verificationMode() const override { return "entropy sanity check"; }
};

class WipeEngine {
    static bool writeAll(int fd, const char* data, size_t size) {
        size_t total = 0;
        while (total < size) {
            ssize_t wrote = ::write(fd, data + total, size - total);
            if (wrote < 0) { if (errno == EINTR) continue; return false; }
            if (wrote == 0) return false;
            total += static_cast<size_t>(wrote);
        }
        return true;
    }
public:
    WipeResult run(const Device& device, WipeMethod& method) const {
        const long long total = device.sizeBytes();
        if (total <= 0) throw WipeException("Invalid device size");
        vector<char> buf(CHUNK_SZ);
        int rawFd = open(device.path().c_str(), O_RDWR | O_SYNC);
        if (rawFd < 0) throw WipeException(string("Cannot open device: ") + strerror(errno));
        ScopedFd fd(rawFd);
        string startTime = Utility::nowStamp();
        auto   start     = chrono::steady_clock::now();
        long long written = 0;
        while (written < total) {
            size_t toWrite = static_cast<size_t>(min<long long>(buf.size(), total - written));
            method.fill(buf.data(), toWrite);
            if (!writeAll(fd.get(), buf.data(), toWrite))
                throw WipeException(string("Write failed at byte ") + to_string(written) + ": " + strerror(errno));
            written += toWrite;
            double elapsed = chrono::duration<double>(chrono::steady_clock::now() - start).count();
            double speed   = elapsed > 0.0 ? (written / 1e6) / elapsed : 0.0;
            ConsoleUI::updateProgress(written, total, speed);
        }
        if (fsync(fd.get()) == -1)
            throw WipeException("fsync failed: " + string(strerror(errno)));
        bool verified = method.verify(fd.get(), device);
        if (!verified)
            throw WipeException("Post-wipe verification failed on " + device.path());
        double elapsed  = chrono::duration<double>(chrono::steady_clock::now() - start).count();
        double avgSpeed = elapsed > 0.0 ? (written / 1e6) / elapsed : 0.0;
        ConsoleUI::finishProgress("Wipe complete. Verified.");
        return WipeResult(true, true, written, static_cast<int>(elapsed),
                          avgSpeed, method.name(), method.verificationMode(),
                          startTime, Utility::nowStamp());
    }
};
