using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using JxForensics.Ui.Models;

namespace JxForensics.Ui.Services;

public sealed record ScanOutcome(
    VolumeInfo? Volume,
    IReadOnlyList<ScanRecord> Records,
    IReadOnlyList<CarvedItem>? Carved = null);

public sealed record LicenseStatus(bool IsPro, string Text);

/// <summary>
/// What the engine says about this computer's code: the code itself, and how
/// many of the machine's facts were readable, so the screen can be honest about
/// a weak code instead of showing it as if it were a strong one.
/// </summary>
public sealed record MachineCodeInfo(string Code, int Components, int ComponentsPossible);

/// <summary>
/// The UI never touches the image itself. It asks the engine, and the only
/// engine that exists today shells out to the Rust CLI and reads its JSONL
/// contract. That keeps the recovery logic in exactly one place, and this
/// interface is where an in-process binding would plug in later.
/// </summary>
public interface IScanEngine
{
    Task<VolumeInfo?> VolumeAsync(string imagePath, CancellationToken cancellationToken);

    Task<ScanOutcome> ScanAsync(string imagePath, CancellationToken cancellationToken);

    /// <summary>
    /// Scan and extract in one pass, reporting each finished record as the
    /// engine produces it, so the log fills while work is happening.
    /// </summary>
    Task<ScanOutcome> ExtractAsync(
        string imagePath,
        string destination,
        Action<ScanRecord> onRecord,
        CancellationToken cancellationToken);

    Task<LicenseStatus> LicenseStatusAsync(CancellationToken cancellationToken);

    /// <summary>This computer's machine code, as the engine computes it.</summary>
    Task<MachineCodeInfo?> MachineCodeAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Store an imported licence file where the engine looks for it and verify
    /// it there. A licence that does not verify is not a licence.
    /// </summary>
    Task<LicenseStatus> ImportLicenceAsync(string path, CancellationToken cancellationToken);
}
