// SIGFM algorithm for libfprint

// Copyright (C) 2022 Matthieu CHARETTE <matthieu.charette@gmail.com>
// Copyright (c) 2022 Natasha England-Elbro <natasha@natashaee.me>
// Copyright (c) 2022 Timur Mangliev <tigrmango@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later
//

// Adapted 2026-12-14 from the copy in sigfm/sigfm.cpp (LGPL-2.1-or-later).
// The original angle scoring loop is unmodified. Python provides the ordered,
// ratio-filtered, unique pixel correspondences produced with OpenCV's wheel.
#include <algorithm>
#include <cmath>
#include <vector>
namespace {
constexpr double length_match = 0.05, angle_match = 0.05;
constexpr std::size_t min_match = 5;
struct Point { int x, y; };
struct match { Point p1, p2; };
struct angle {
    double cos;
    double sin;
    match corr_matches[2];
    angle(double cos_, double sin_, match m1, match m2)
        : cos{cos_}, sin{sin_}, corr_matches{m1, m2}
    {
    }
};
} // namespace


extern "C" int sigfm_geometry(const int* xy, int n) {
    if (!xy || n < 0 || n > 176) return -1;
    try {
        std::vector<match> matches;
        for (int i = 0; i < n; ++i, xy += 4) {
            for (int j = 0; j < 4; ++j)
                if (xy[j] < 0 || xy[j] > ((j & 1) ? 112 : 288)) return -1;
            matches.push_back({{xy[0], xy[1]}, {xy[2], xy[3]}});
        }
        std::vector<angle> angles;
        for (std::size_t j = 0; j < matches.size(); j++) {
            match match_1 = matches[j];
            for (std::size_t k = j + 1; k < matches.size(); k++) {
                match match_2 = matches[k];

                int vec_1[2] = {match_1.p1.x - match_2.p1.x,
                                match_1.p1.y - match_2.p1.y};
                int vec_2[2] = {match_1.p2.x - match_2.p2.x,
                                match_1.p2.y - match_2.p2.y};

                double length_1 = sqrt(pow(vec_1[0], 2) + pow(vec_1[1], 2));
                double length_2 = sqrt(pow(vec_2[0], 2) + pow(vec_2[1], 2));

                if (1 - std::min(length_1, length_2) /
                            std::max(length_1, length_2) <=
                    length_match) {

                    double product = length_1 * length_2;
                    angles.emplace_back(angle(
                        M_PI / 2 +
                            asin((vec_1[0] * vec_2[0] + vec_1[1] * vec_2[1]) /
                                 product),
                        acos((vec_1[0] * vec_2[1] - vec_1[1] * vec_2[0]) /
                             product),
                        match_1, match_2));
                }
            }
        }

        if (angles.size() < min_match) {
            return 0;
        }

        int count = 0;
        for (std::size_t j = 0; j < angles.size(); j++) {
            angle angle_1 = angles[j];
            for (std::size_t k = j + 1; k < angles.size(); k++) {
                angle angle_2 = angles[k];

                if (1 - std::min(angle_1.sin, angle_2.sin) /
                                std::max(angle_1.sin, angle_2.sin) <=
                        angle_match &&
                    1 - std::min(angle_1.cos, angle_2.cos) /
                                std::max(angle_1.cos, angle_2.cos) <=
                        angle_match) {

                    count += 1;
                }
            }
        }
        return count;
    }
    catch (...) {
        return -1;
    }
}

