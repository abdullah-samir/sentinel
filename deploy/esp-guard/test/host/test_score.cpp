// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The score for movement is computed on the board with whole numbers. Here the same formula with
// real ones, as the movement team wrote it down, for random, still and moving waves.
#include "../../src/guard_talk.h"
#include <math.h>
#include <algorithm>
#include "check.h"
using namespace guard;

static double chance() { return std::uniform_real_distribution<>(0, 1)(dice); }

static int formula(const uint8_t (*shape)[CARRIERS], int n) {
  std::vector<double> value(static_cast<size_t>(n));
  for (int s = 0; s < n; s++) {
    double sum = 0; int pairs = 0;
    for (int i = 0; i + 4 < CARRIERS; i++) {
      if (i < 26 && i + 4 >= 26) continue;               // both carriers in the same half
      double a = 0, b = 0;
      for (int k = 0; k < n; k++) { a += shape[k][i]; b += shape[k][i + 4]; }
      sum += (shape[s][i] - a / n) / 80 * ((shape[s][i + 4] - b / n) / 80); pairs++;
    }
    value[static_cast<size_t>(s)] = sum / pairs;
  }
  std::sort(value.begin(), value.end());
  const int cut = n / 4; double mean = 0;
  for (int k = cut; k < n - cut; k++) mean += value[static_cast<size_t>(k)] / (n - 2 * cut);
  return static_cast<int>(std::min(1000.0, round(1000 * sqrt(std::max(0.0, mean * n / (n - 1))))));
}

int main() {
  int apart = 0, least = 1000, most = 0;
  for (int k = 0; k < 2000; k++) {
    // three are enough for the lines about everybody, five for that of one access point
    const int n = Everybody::LEAST + static_cast<int>(roll(SHAPES - Everybody::LEAST + 1));
    static uint8_t shape[SHAPES][CARRIERS];
    const double move = k % 4 * .08, noise = .01 + chance() * .1;
    for (int s = 0; s < n; s++) {
      int8_t iq[2 * CARRIERS];
      double size[CARRIERS], mean = 0;
      const double turn = chance() * 6.28, loud = 20 + chance() * 60;
      for (int c = 0; c < CARRIERS; c++) {
        const double a = loud * (1 + .4 * sin(c * .2) + move * sin(c * .15 + turn)
            + noise * (chance() - .5) * 3), w = chance() * 6.28;
        iq[2 * c] = static_cast<int8_t>(std::clamp(a * cos(w), -128., 127.));
        iq[2 * c + 1] = static_cast<int8_t>(std::clamp(a * sin(w), -128., 127.));
        size[c] = hypot(iq[2 * c], iq[2 * c + 1]); mean += size[c] / CARRIERS;
      }
      shape_of(iq, shape[s]);
      for (int c = 0;
          c < CARRIERS; c++) CHECK(fabs(std::min(255., size[c] / mean * 80) - shape[s][c]) <= 1.01,
          "carrier %d", c);
    }
    const uint8_t* row[SHAPES];
    for (int s = 0; s < n; s++) row[s] = shape[s];
    const int got = score_of(row, n, Everybody::LEAST), want = formula(shape, n);
    CHECK(score(shape, n) == (n < SHAPES_LEAST ? 0 : got));
    apart = std::max(apart, abs(got - want));
    least = std::min(least, got);
    most = std::max(most, got);
  }
  printf("  scores %d to %d, at most %d from the formula\n", least, most, apart);
  CHECK(apart <= 1);
  // the most uneven that can be, too few, none
  static uint8_t wild[SHAPES][CARRIERS];
  for (int s = 0; s < SHAPES; s++) for (int c = 0; c < CARRIERS; c++) wild[s][c] = (s + c / 26) % 2
      ? 255 : 0;
  CHECK(score(wild, SHAPES) == 1000);
  CHECK(score(wild, SHAPES_LEAST - 1) == 0);
  CHECK(score(wild, 0) == 0);
  int8_t extreme[2 * CARRIERS]; uint8_t s[CARRIERS];
  memset(extreme, 0x80, sizeof extreme); shape_of(extreme, s); CHECK(s[0] == 80);
  memset(extreme, 0, sizeof extreme); shape_of(extreme, s); CHECK(s[0] == 0);
  return verdict("score");
}
