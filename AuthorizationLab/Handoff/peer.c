/* Receives a one-challenge decision from an ordinary user process.
 * No credential, template, subprocess or privileged operation in the plug-in.
 */
#include "peer.h"
#include "lab_config.h"
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return INT64_MAX;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool wait_fd(int fd, short mode, int64_t end) {
    for (;;) {
        int64_t remaining = end - now_ms();
        if (remaining <= 0) return false;
        struct pollfd pollfd = { .fd = fd, .events = mode, .revents = 0 };
        int result = poll(&pollfd, 1, (int)remaining);
        if (result < 0 && errno == EINTR) continue;
        return result == 1 && (pollfd.revents & mode) != 0;
    }
}

static bool transfer(int fd, void *payload, size_t left, bool write_mode, int64_t end) {
    uint8_t *p = payload;
    while (left) {
        if (!wait_fd(fd, write_mode ? POLLOUT : POLLIN, end)) return false;
        ssize_t n = write_mode ? send(fd, p, left, 0) : recv(fd, p, left, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return false;
        p += n;
        left -= (size_t)n;
    }
    return true;
}

static bool verify(const uint8_t *body, size_t bodylen, const uint8_t *signature, size_t siglen) {
    const void *keys[] = { kSecAttrKeyType, kSecAttrKeyClass };
    const void *vals[] = { kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPublic };
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 2,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    CFDataRef pub = CFDataCreate(NULL, lab_public_key, sizeof(lab_public_key));
    SecKeyRef key = pub && attrs ? SecKeyCreateWithData(pub, attrs, NULL) : NULL;
    CFDataRef msg = CFDataCreate(NULL, body, (CFIndex)bodylen);
    CFDataRef sig = CFDataCreate(NULL, signature, (CFIndex)siglen);
    bool ok = key && msg && sig &&
        SecKeyVerifySignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, msg, sig, NULL);
    if (sig) CFRelease(sig);
    if (msg) CFRelease(msg);
    if (key) CFRelease(key);
    if (pub) CFRelease(pub);
    if (attrs) CFRelease(attrs);
    return ok;
}

bool clevo_lab_peer_confirmed(void) {
    static const uint8_t label[] = "CLEVO-AUTHZ-LAB-1";
    uint8_t body[sizeof(label) - 1 + sizeof(lab_scope) + 32 + 1];
    memcpy(body, label, sizeof(label) - 1);
    memcpy(body + sizeof(label) - 1, lab_scope, sizeof(lab_scope));
    if (SecRandomCopyBytes(kSecRandomDefault, 32, body + sizeof(label) - 1 + sizeof(lab_scope))) return false;
    int64_t start = now_ms();
    if (start >= INT64_MAX - 1800) return false;
    int64_t end = start + 1800;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    bool approved = false;
    struct sockaddr_in addr = { .sin_len = sizeof(addr), .sin_family = AF_INET,
        .sin_port = htons(LAB_PORT), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) goto done;
    if (fcntl(fd, F_SETFL, O_NONBLOCK)) goto done;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        if (errno != EINPROGRESS || !wait_fd(fd, POLLOUT, end)) goto done;
        int err = 0;
        socklen_t len = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) || err) goto done;
    }
    if (!transfer(fd, body, sizeof(body) - 1, true, end)) goto done;
    uint8_t header[2], sig[80];
    if (!transfer(fd, header, sizeof(header), false, end)) goto done;
    if (header[0] != 1 || header[1] == 0 || header[1] > sizeof(sig)) goto done;
    if (!transfer(fd, sig, header[1], false, end)) goto done;
    body[sizeof(body) - 1] = header[0];
    approved = verify(body, sizeof(body), sig, header[1]) && now_ms() < end;
done:
    close(fd);
    return approved;
}
