using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using JxForensics.Ui.Models;

namespace JxForensics.Ui.Services;

public sealed record ScanOutcome(
    VolumeInfo? Volume,
    IReadOnlyList<ScanRecord> Records,
    IReadOnlyList<CarvedItem>? Carved = null,
    /// <summary>
    /// Where the run's JSONL report was written. A run leaves it on disk for
    /// the person to keep: the report is evidence, and a report deleted at the
    /// end of the run is a report nobody can hand to anyone.
    /// </summary>
    string? ReportPath = null);

/// <summary>What the engine says about the licence in hand.</summary>
public enum LicenceState
{
    /// <summary>The engine could not be asked, or gave no answer to read.</summary>
    Unknown,

    /// <summary>No licence loaded. A paid build can import one; a free one cannot.</summary>
    Free,

    /// <summary>A licence verified for this computer.</summary>
    Licensed,

    /// <summary>A licence file was found and refused: edited, expired, or another machine's.</summary>
    Refused,
}

/// <summary>
/// The engine's account of the licence, drawn as it stands.
///
/// <paramref name="Verifier"/> and <paramref name="State"/> answer two different
/// questions and the screen needs both: whether this executable can verify a
/// licence at all, and what the licence in hand amounts to. A paid build with no
/// licence is verifier: true, state: Free, which is what makes the import button
/// live instead of leaving a paying buyer on a dead screen.
/// </summary>
public sealed record LicenceInfo(
    bool Verifier,
    LicenceState State,
    string Edition = "",
    string Terms = "",
    DateTimeOffset? Activated = null,
    DateTimeOffset? Expires = null,
    string Message = "",
    IReadOnlyList<string>? Features = null,
    string Code = "")
{
    public bool IsLicensed => State == LicenceState.Licensed;

    public bool IsRefused => State == LicenceState.Refused;

    public bool IsUnknown => State == LicenceState.Unknown;

    /// <summary>The engine could not be asked at all.</summary>
    public static LicenceInfo Unasked(string message) =>
        new(false, LicenceState.Unknown, Message: message);
}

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

    /// <summary>
    /// Look at a file before scanning it: the volume facts when it is a volume,
    /// or what it is instead. <see cref="VolumeAsync"/> answers null for every
    /// failure, which cannot tell a whole-disk image from a text file, so the
    /// screen had nothing to say. The default keeps an engine that only knows
    /// the volume question working: it reports a readable volume, or a file it
    /// could not read.
    /// </summary>
    async Task<SourceProbe> ProbeAsync(string imagePath, CancellationToken cancellationToken)
    {
        var volume = await VolumeAsync(imagePath, cancellationToken).ConfigureAwait(false);
        return volume is null
            ? SourceProbe.Failed(SourceProblemKind.NotAVolume)
            : SourceProbe.Ok(volume);
    }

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

    /// <summary>
    /// What to do when a destination file already exists: `rename` (default),
    /// `skip` or `cancel`. Overwriting is not a value this property accepts,
    /// because the engine does not offer it. An engine that cannot honour a
    /// choice keeps the safe default rather than pretending it applied it.
    /// </summary>
    string ConflictPolicy
    {
        get => "rename";
        set { }
    }

    /// <summary>
    /// Whether the run may read clusters the allocation map does not cover. Off
    /// by default: those bytes may belong to another file. An engine that cannot
    /// honour it keeps the refusal, which is the safe value.
    /// </summary>
    bool ExtractUnknown
    {
        get => false;
        set { }
    }

    /// <summary>What the engine reports about the licence, for the screen.</summary>
    Task<LicenceInfo> LicenseStatusAsync(CancellationToken cancellationToken);

    /// <summary>This computer's machine code, as the engine computes it.</summary>
    Task<MachineCodeInfo?> MachineCodeAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Ask the engine to install a licence file where it looks for it, and to say
    /// what that file grants. The engine verifies first and writes second, so a
    /// refused file leaves nothing behind and its refusal comes back as the
    /// answer rather than as an exception.
    /// </summary>
    Task<LicenceInfo> ImportLicenceAsync(string path, CancellationToken cancellationToken);
}
