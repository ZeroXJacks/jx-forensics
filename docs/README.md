# Documentation

What each file here answers, in the order a reader usually needs them.

| File | The question it answers |
|---|---|
| [quickstart.md](quickstart.md) | The first run, start to finish: what an image is, the five steps, how to read a verdict, and what the tool refuses. Start here if you have not used it. |
| [architecture.md](architecture.md) | How the engine is put together: the scan, the verdict, the confidence parts, and where each filesystem's reader sits. |
| [jsonl-contract.md](jsonl-contract.md) | What one line of the output means, field by field, including the fields added in the P0 and P1 work. Anything that reads the output reads this. |
| [build.md](build.md) | How to build the engine, the command line and the desktop app from source, on Linux and Windows. |
| [performance.md](performance.md) | What a run costs: wall time and peak RSS, measured on named images with the release binary, and what the numbers say about scaling. |
| [compression-notes.md](compression-notes.md) | What decoding NTFS compression took, and which parts are still unproven. |
| [machine-binding.md](machine-binding.md) | What the paid edition's per-machine licence stops, and what it does not. |
| [machine-code-spec.md](machine-code-spec.md) | The exact machine-code format the app computes and the issuer signs. |
| [release-notes-1.0.1.md](release-notes-1.0.1.md) | What changed in 1.0.1, in the words the release used. |

The README at the repository root is the product description: what it recovers,
what it refuses, and what it does not claim. This file is the map to the rest.
