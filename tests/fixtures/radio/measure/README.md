# 60 measured frames of the Pi's own Wi-Fi chip

`bcm43455c0-60-frames.pcap` is a piece of `CSIKit/data/nexmon/example_43455c0.pcap` from
[Gi-z/CSIKit](https://github.com/Gi-z/CSIKit) (commit d2705ab, frames 100 to 159; channel 36, 80 MHz;
one sender, all receipts of joined frames). The sender's address was replaced by an invented one.
`own-piece.npy` holds what CSIKit's own table of the expected values
(`tests/matlab/nexmon/mats/example_43455c0.mat`) says of the same frames, the 52 carriers of channel
36 only; zeros where that table leaves a frame out (it skips packets that are 4 bytes longer).

The licence of that recording:

> MIT License
> Copyright (c) 2020 GLENN FORBES
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.
