# Embedded Cybersecurity Lab

**Can a cooling fan controller trust the command it just received?** Follow one small device from its first input byte to its next firmware update. Learn on a laptop, then use the hardware checklist to identify what still needs proof on a board.

[Start the course](COURSE.md) · [Board checklist and references](FIELD.md) · [Original OpenSSL notes](readme.txt)

## First run

You need a Linux shell or WSL, a C11 compiler, Make, Python 3.9+ and the OpenSSL 3 command line. On Ubuntu 24.04, install missing tools with `sudo apt install build-essential python3 openssl`. No Python packages or physical board are needed for the new labs.

From the repository root, run

```sh
make frame
```

Look for `ACCEPT  maximum payload` and `REJECT  over capacity`. Both frames contain the number of bytes they promise. Why does only one pass? [Read lesson 2](COURSE.md#2-read-a-frame-in-c) for the answer.

## Choose a lesson

| Lesson | Question | Practice |
|---|---|---|
| [1 · Threat modeling](COURSE.md#1-draw-the-device) | What could interrupt cooling? | Draw trust boundaries |
| [2 · Embedded C](COURSE.md#2-read-a-frame-in-c) | Is this frame safe to read? | `make frame` |
| [3 · Cryptography](COURSE.md#3-choose-the-evidence) | What does each primitive prove? | Choose a key owner |
| [4 · Boot and OTA](COURSE.md#4-review-a-release) | Should the device try this release? | `make update` |
| [5 · Automotive communication](COURSE.md#5-track-a-command) | Is this command fresh? | `make messages` |
| [6 · Recovery](COURSE.md#6-plan-for-power-loss) | What survives a reset? | Design a power-loss test |
| [7 · Hardware and lifecycle](FIELD.md) | What evidence belongs in a release review? | Build a verification record |

Run **`make test`** for all 20 cases. A printed rejection is an expected result for some inputs. A failed check stops Make with an error. The three programs are independent teaching models with different wire formats. They never drive a motor or install firmware.

## Where this started

The [C digest and RSA example](Pub_Priv_Digest/hash_enc_dec.c), [Python console demo](demo1) and [Tkinter demo](demo.py) preserve the original experiments. Compare the digest in the C example with the signed manifest in lesson 4. The Python demos use the separate `cryptography` package.

**Treat every original PEM key as public.** The GUI also prints private key material. Keep these examples isolated from real credentials. The new labs generate disposable keys and never read the original PEM files.

## Extend the course

Next topics for hands-on labs include device certificates and mutual TLS, RTOS isolation, hardware-backed key storage and a board-based boot trial. Each contribution should include a device decision, a runnable example or worksheet, expected results, a failure case and a statement of what remains untested. Add runnable checks to `make test`.
