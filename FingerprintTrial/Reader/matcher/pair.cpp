// SPDX-License-Identifier: LGPL-2.1-or-later
// Read two fixed-size frames in memory, emit one score. Never enroll or authenticate.
#include "sigfm/sigfm.h"
#include <opencv2/core.hpp>
#include <array>
#include <cstdio>
#include <memory>

namespace {
constexpr int W = 144, H = 56, N = W * H;
using Info = std::unique_ptr<SigfmImgInfo, decltype(&sigfm_free_info)>;
Info extract(const SigfmPix* pixels) {
    std::array<SigfmPix, 4 * N> expanded;
    for (int y=0; y<2*H; ++y)
        for (int x=0; x<2*W; ++x)
            expanded[y*(2*W) + x] = pixels[(y/2)*W + x/2];
    return Info(sigfm_extract(expanded.data(), W*2, H*2), &sigfm_free_info);
}
int fail(int code, const char* msg) {
    std::fprintf(stderr, "%s\n", msg);
    return code;
}
}

int main(int argc, char**) {
    std::array<SigfmPix, 2 * N> data;
    if (argc != 1 || std::fread(data.data(),1,data.size(),stdin) != data.size()
        || std::fgetc(stdin) != EOF || std::ferror(stdin))
        return fail(2, "expected two 8064-byte frames on stdin");
    try {
        cv::setNumThreads(1);
        auto reference = extract(data.data());
        auto probe = extract(data.data() + N);
        if (!reference || !probe) return fail(4, "extraction error");
        if (sigfm_keypoints_count(reference.get()) < 25 ||
            sigfm_keypoints_count(probe.get()) < 25)
            return fail(3, "low quality; recapture");
        const int score = sigfm_match_score(reference.get(), probe.get());
        if (score < 0) return fail(4, "matcher error");
        std::printf("%d\n", score);
        return 0;
    } catch (...) {
        return fail(4, "matcher unavailable");
    }
}
