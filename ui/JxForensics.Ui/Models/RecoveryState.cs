namespace JxForensics.Ui.Models;

/// <summary>
/// The engine's judgement of a record's data, as the interface draws it. The
/// verdict rule's geometry is this value: solid for intact, split for partial,
/// broken for overwritten. Colour is never the only carrier.
/// </summary>
public enum RecoveryState
{
    Intact,
    Partial,
    Overwritten,
    Resident,
    Refused,
    NoData,
    /// <summary>
    /// The engine could not judge: `$Bitmap` does not cover the record's
    /// clusters, or the record's own attribute list is incomplete. This is not a
    /// weaker kind of intact and must never be drawn as one.
    /// </summary>
    Unknown,
    Directory,
}

public static class RecoveryStateMap
{
    public static RecoveryState Parse(string? wire) => wire switch
    {
        "intact" => RecoveryState.Intact,
        "partial" => RecoveryState.Partial,
        "overwritten" => RecoveryState.Overwritten,
        "resident" => RecoveryState.Resident,
        "refused" => RecoveryState.Refused,
        "unknown" => RecoveryState.Unknown,
        "directory" => RecoveryState.Directory,
        _ => RecoveryState.NoData,
    };
}
