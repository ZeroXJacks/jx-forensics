using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using JxForensics.Ui.Models;

namespace JxForensics.Ui.Services;

public sealed record LicenseStatus(bool IsPro, string Text);

/// <summary>
/// The UI never touches the image itself. It asks an engine, and the only
/// engine that exists today shells out to the Rust CLI and reads its JSONL.
/// That keeps the UI honest while the FFI layer is not built yet: the
/// recovery logic lives in exactly one place, and this interface is where a
/// future in-process binding plugs in.
/// </summary>
public interface IScanEngine
{
    Task<IReadOnlyList<ScanRecord>> ScanAsync(
        string imagePath,
        string? extractDirectory,
        IProgress<string>? progress,
        CancellationToken cancellationToken);

    Task<LicenseStatus> LicenseStatusAsync(CancellationToken cancellationToken);
}
