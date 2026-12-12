using System;
using System.Collections.Generic;
using System.Globalization;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;

namespace JxForensics.Ui.ViewModels;

/// <summary>
/// One carved item in the list. It is deliberately not a record: it has no name,
/// no path, no owner and no date, and it says so in the places a record would
/// have shown them. A carved JPEG is "JPEG image, 670,769 bytes, offset
/// 0x770000", never a file name guessed from the bytes.
/// </summary>
public sealed class CarvedRowViewModel
{
    private readonly CarvedItem _item;
    private readonly Loc _loc;

    public CarvedRowViewModel(CarvedItem item, Loc loc)
    {
        _item = item;
        _loc = loc;
    }

    public CarvedItem Item => _item;

    /// <summary>What the format is, in words, from the signature the engine matched.</summary>
    public string FormatText => _item.Kind switch
    {
        "jpeg" => _loc.CarveFormatJpeg,
        "png" => _loc.CarveFormatPng,
        "pdf" => _loc.CarveFormatPdf,
        "zip" => _loc.CarveFormatZip,
        _ => _item.Kind,
    };

    public string OffsetText => "0x" + _item.Offset.ToString("x", CultureInfo.InvariantCulture);

    public string SizeText => _item.Complete
        ? CliScanEngine.FormatBytes(_item.Size)
        : _loc.CarveUnfinished;

    public string HashText => _item.Sha256 is { Length: > 0 } h ? h : _loc.CommonNone;

    public string StateText => _item.Complete ? _loc.CarveComplete : _loc.CarveUnfinished;

    public bool IsComplete => _item.Complete;

    /// <summary>The one line the list shows under the format: size and where it sits.</summary>
    public string DetailText => string.Format(
        CultureInfo.InvariantCulture,
        "{0} · {1}",
        SizeText,
        OffsetText);

    /// <summary>The sentence the panel shows, because nothing else here can be known.</summary>
    public string NoteText => _item.Complete ? _loc.CarveNoteComplete : _loc.CarveNoteUnfinished;

    public string ActionText => _item.Complete ? _loc.CarveActionExtract : _loc.CarveActionNone;

    public bool CanExtract => _item.Complete;
}
