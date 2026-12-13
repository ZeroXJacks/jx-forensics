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
        "directory" => RecoveryState.Directory,
        _ => RecoveryState.NoData,
    };
}
