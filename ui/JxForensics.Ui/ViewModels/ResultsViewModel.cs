using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Windows.Input;
using JxForensics.Ui.Models;
using JxForensics.Ui.Services;
using JxForensics.Ui.Strings;

namespace JxForensics.Ui.ViewModels;

/// <summary>
/// The results screen: the verdict band first, then the register. Every number
/// here is counted from the engine's records; nothing is a placeholder.
/// </summary>
public sealed class ResultsViewModel : ObservableObject
{
    private readonly Loc _loc;
    private readonly List<RecordRowViewModel> _all = new();
    private VolumeInfo? _volume;
    private RecordRowViewModel? _selected;
    private CarvedRowViewModel? _selectedCarved;
    private int _carvedCount;
    private int _carvedComplete;
    private bool _showFree = true;
    private bool _showPartial = true;
    private bool _showOverwritten = true;
    private bool _showUnknown = true;
    private string _search = string.Empty;
    private int _intact;
    private int _partial;
    private int _overwritten;
    private int _unknown;
    private int _other;
    private string _scope = string.Empty;

    public ResultsViewModel(Loc loc)
    {
        _loc = loc;
        ToggleFreeCommand = new RelayCommand(() => { _showFree = !_showFree; ApplyFilter(); });
        TogglePartialCommand = new RelayCommand(() => { _showPartial = !_showPartial; ApplyFilter(); });
        ToggleOverwrittenCommand = new RelayCommand(() => { _showOverwritten = !_showOverwritten; ApplyFilter(); });
        ToggleUnknownCommand = new RelayCommand(() => { _showUnknown = !_showUnknown; ApplyFilter(); });
        ExtractCarvedCommand = new RelayCommand(() =>
        {
            if (_selectedCarved?.CanExtract == true)
            {
                CarvedExtractRequested?.Invoke();
            }
        });
        ShowRecordTabCommand = new RelayCommand(() => SelectPanel("record"));
        ShowPreviewTabCommand = new RelayCommand(() => SelectPanel("preview"));
        ShowAuditTabCommand = new RelayCommand(() => SelectPanel("audit"));
        ClearFiltersCommand = new RelayCommand(() =>
        {
            _showFree = _showPartial = _showOverwritten = _showUnknown = true;
            _search = string.Empty;
            Raise(nameof(Search));
            ApplyFilter();
        });
    }

    public Loc Loc => _loc;

    /// <summary>Which grid column the rail sits in: leading edge in either direction.</summary>
    public int RailColumn { get; private set; }

    public int SideColumn { get; private set; } = 2;

    public void SetDirection(bool rightToLeft)
    {
        // Avalonia mirrors grid columns under a right-to-left flow direction, so
        // the order stays as authored and the framework does the flipping.
        _ = rightToLeft;
        RailColumn = 0;
        SideColumn = 2;
        Raise(nameof(RailColumn));
        Raise(nameof(SideColumn));
    }

    public ObservableCollection<RecordRowViewModel> Rows { get; } = new();

    /// <summary>
    /// Carved items live in their own collection, not in Rows. They are not
    /// records: keeping them apart is what stops the verdict counts, the method
    /// row and the record numbers from quietly including them.
    /// </summary>
    public ObservableCollection<CarvedRowViewModel> CarvedRows { get; } = new();

    /// <summary>Raised when the user asks to extract a carved item.</summary>
    public Action? CarvedExtractRequested { get; set; }

    public ICommand ToggleFreeCommand { get; }

    public ICommand TogglePartialCommand { get; }

    public ICommand ToggleOverwrittenCommand { get; }

    /// <summary>Whether records the engine could not judge are shown.</summary>
    public ICommand ToggleUnknownCommand { get; }

    public ICommand ClearFiltersCommand { get; }

    /// <summary>
    /// The three tabs on the record panel. Record is what the tool made of the
    /// record; Audit is the record as the engine wrote it, verbatim, which is
    /// why that tab is the only place an English sentence is correct in an
    /// Arabic session.
    /// </summary>
    public ICommand ShowRecordTabCommand { get; }

    public ICommand ShowPreviewTabCommand { get; }

    public ICommand ShowAuditTabCommand { get; }

    public ICommand ExtractCarvedCommand { get; }

    public string Search
    {
        get => _search;
        set
        {
            if (Set(ref _search, value ?? string.Empty))
            {
                ApplyFilter();
            }
        }
    }

    public bool ShowFree => _showFree;

    public bool ShowPartial => _showPartial;

    public bool ShowOverwritten => _showOverwritten;

    /// <summary>Whether records the engine could not judge are in the register.</summary>
    public bool ShowUnknown => _showUnknown;

    public RecordRowViewModel? Selected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value))
            {
                if (value is not null && _selectedCarved is not null)
                {
                    _selectedCarved = null;
                    Raise(nameof(SelectedCarved));
                }

                RaiseSelection();
            }
        }
    }

    public CarvedRowViewModel? SelectedCarved
    {
        get => _selectedCarved;
        set
        {
            if (Set(ref _selectedCarved, value))
            {
                if (value is not null && _selected is not null)
                {
                    // one panel, one selection: choosing a carved item lets go
                    // of the record, so the panel never shows half of each
                    _selected = null;
                    Raise(nameof(Selected));
                    Raise(nameof(HasSelection));
                }

                RaiseSelection();
            }
        }
    }

    public bool HasSelection => _selected is not null || _selectedCarved is not null;

    public bool SelectedIsCarved => _selectedCarved is not null;

    private string _panelTab = "record";

    /// <summary>Open a panel tab without a click, for the render test.</summary>
    public void ShowAuditTab() => SelectPanel("audit");

    /// <summary>Open the record tab without a click, for the render test.</summary>
    public void ShowRecordTab() => SelectPanel("record");

    private void SelectPanel(string tab)
    {
        _panelTab = tab;
        Raise(nameof(ShowRecordPanel));
        Raise(nameof(ShowPreviewPanel));
        Raise(nameof(ShowAuditPanel));
        Raise(nameof(SelectedEngineNotes));
        Raise(nameof(SelectedHasEngineNotes));
        Raise(nameof(ShowPreviewPanel));
        Raise(nameof(ShowAuditPanel));
        Raise(nameof(SelectedEngineNotes));
        Raise(nameof(SelectedHasEngineNotes));
        Raise(nameof(RecordTabOn));
        Raise(nameof(PreviewTabOn));
        Raise(nameof(AuditTabOn));
    }

    public bool RecordTabOn => _panelTab == "record";

    public bool PreviewTabOn => _panelTab == "preview";

    public bool AuditTabOn => _panelTab == "audit";

    /// <summary>The record blocks hide while a carved item is selected.</summary>
    public bool ShowRecordPanel => _selectedCarved is null && _panelTab == "record";

    /// <summary>The preview tab: what the tool can show of the file itself.</summary>
    public bool ShowPreviewPanel => _selectedCarved is null && _panelTab == "preview";

    /// <summary>The audit tab: the record as the engine wrote it, verbatim.</summary>
    public bool ShowAuditPanel => _selectedCarved is null && _panelTab == "audit";

    /// <summary>The engine's own note sentences, in the language it wrote them.</summary>
    public string SelectedEngineNotes => _selected?.EngineNotes ?? string.Empty;

    public bool SelectedHasEngineNotes => !string.IsNullOrEmpty(_selected?.EngineNotes);

    public bool HasCarved => _carvedCount > 0;

    public string CarvedHeaderText => _loc.CarveSection;

    public string CarvedNoteText => _loc.CarveSectionD;

    public string CarvedCountText => string.Format(
        CultureInfo.InvariantCulture, _loc.CarveCount, _carvedCount.ToString("N0", CultureInfo.InvariantCulture));

    public string CarvedBandText => _loc.CarveBand;

    public string CarvedWhereText => _loc.CarveWhere;

    public string CarvedFormat => _selectedCarved?.FormatText ?? _loc.CommonNone;

    public string CarvedOffset => _selectedCarved?.OffsetText ?? _loc.CommonNone;

    public string CarvedSize => _selectedCarved?.SizeText ?? _loc.CommonNone;

    public string CarvedHash => _selectedCarved?.HashText ?? _loc.CommonNone;

    public string CarvedState => _selectedCarved?.StateText ?? _loc.CommonNone;

    public string CarvedNote => _selectedCarved?.NoteText ?? string.Empty;

    public string CarvedAction => _selectedCarved?.ActionText ?? _loc.CarveActionNone;

    public bool CarvedCanExtract => _selectedCarved?.CanExtract ?? false;

    public bool HasRecords => _all.Count > 0;

    /// <summary>
    /// A volume the engine read with nothing deleted on it. That is a result, and
    /// it needs a sentence: an empty register with no message reads as a failure.
    /// </summary>
    public bool IsEmpty => _all.Count == 0;

    public string EmptyTitle => _loc.R2Empty;

    public string EmptyDetail => _loc.R2EmptyD;

    public string ScopeText => _scope;

    public string TotalText => _all.Count.ToString("N0", CultureInfo.InvariantCulture);

    public string FreeText => _intact.ToString("N0", CultureInfo.InvariantCulture);

    public string PartialText => _partial.ToString("N0", CultureInfo.InvariantCulture);

    public string ClaimText => _overwritten.ToString("N0", CultureInfo.InvariantCulture);

    public string OtherText => _other.ToString("N0", CultureInfo.InvariantCulture);

    /// <summary>Records the engine could not judge, counted on their own: an
    /// unknown allocation state is not "other", and folding it in with
    /// resident records and directories would hide the one number a damaged
    /// volume turns on.</summary>
    public string UnknownText => _unknown.ToString("N0", CultureInfo.InvariantCulture);

    public double FreeFraction => Fraction(_intact);

    public double PartialFraction => Fraction(_partial);

    public double ClaimFraction => Fraction(_overwritten);

    public double UnknownFraction => Fraction(_unknown);

    /// <summary>
    /// Whether the scan's allocation judgement is limited by the map it had. When
    /// it is, the screen says so above the register: a truncated map is the
    /// difference between "nothing was reused" and "nothing could be checked".
    /// </summary>
    public bool HasBitmapLimit => _volume?.HasAllocationLimit == true;

    public string BitmapLimitText
    {
        get
        {
            if (_volume is null || !_volume.HasAllocationLimit)
            {
                return string.Empty;
            }

            var covered = (_volume.BitmapClusters ?? 0).ToString("N0", CultureInfo.InvariantCulture);
            var clusters = _volume.ClusterCount.ToString("N0", CultureInfo.InvariantCulture);
            return _loc.Format("r2.bitmaplimit", covered, clusters);
        }
    }

    /// <summary>"Selected 1 of 6" in one string, so word order is the translator's, not the layout's.</summary>
    public string SelectionText => _selectedCarved is not null
        ? string.Format(
            CultureInfo.InvariantCulture,
            "{0} {1} {2} {3}",
            _loc.SbSelected,
            "1",
            _loc.SbOf,
            CarvedCountText)
        : string.Format(
            CultureInfo.InvariantCulture,
            "{0} {1} {2} {3}",
            _loc.SbSelected,
            _selected is null ? "0" : "1",
            _loc.SbOf,
            TotalText);

    public string VisibleText => Rows.Count.ToString("N0", CultureInfo.InvariantCulture);

    /// <summary>
    /// The method row in the filter panel. When any record in view had its path
    /// rebuilt from the change journal, the row says so instead of claiming the
    /// table answered for everything.
    /// </summary>
    public string MethodSummaryText =>
        (_volume?.IsFat ?? false) ? _loc.MFat
        : (_volume?.IsExfat ?? false) ? _loc.MExfat
        : Rows.Any(r => r.PathFromJournal) ? _loc.MUsn
        : _loc.MMft;

    // --- selected record, for the panel on the right -------------------------

    public string SelectedName => _selected?.Name ?? _loc.CommonNone;

    public string SelectedPath => _selected?.Path ?? _loc.CommonNone;

    public string SelectedSectorRange => _selected?.SectorRange ?? _loc.CommonNone;

    public string SelectedExtent => _selected?.ExtentText ?? _loc.CommonNone;

    public string SelectedLayout => _selected?.LayoutText ?? _loc.CommonNone;

    public string SelectedRecord => _selected?.RecordText ?? _loc.CommonNone;

    public string SelectedOwner => _selected?.OwnerText ?? _loc.CommonNone;

    /// <summary>The confidence number's named parts, for the detail panel.</summary>
    public string SelectedConfidenceParts => _selected?.ConfidencePartsText ?? string.Empty;

    public string SelectedStateTitle => _selected?.StateTitle ?? _loc.CommonNone;

    public string SelectedVerdictDetail => _selected?.VerdictDetail ?? string.Empty;

    public string SelectedEngineVerdict => _selected?.EngineVerdict ?? string.Empty;

    public string SelectedAction => _selected?.ActionText ?? _loc.RecActionNone;

    public string SelectedNotes => _selected?.NotesText ?? string.Empty;

    public bool SelectedHasJournal => _selected?.HasJournal ?? false;

    public string SelectedJournalTitle => _loc.RecPathUsn;

    public string SelectedJournalNote => _selected?.JournalNote ?? string.Empty;

    public string SelectedJournalDeletedAt => _selected?.JournalDeletedAt ?? _loc.CommonNone;

    public string SelectedJournalReasons => _selected?.JournalReasons ?? _loc.CommonNone;

    public string SelectedJournalEarlierNames => _selected?.JournalEarlierNames ?? _loc.CommonNone;

    public bool SelectedHasEarlierNames => _selected?.HasEarlierNames ?? false;

    public bool SelectedHasNotes => !string.IsNullOrEmpty(_selected?.NotesText);

    /// <summary>
    /// "Record" for an MFT record, "Entry" for a FAT32 or exFAT directory entry.
    /// </summary>
    public string SelectedRecordLabel =>
        (_selected?.PathFromEntrySet ?? false) ? _loc.RecEntry : _loc.R2Rec;

    /// <summary>
    /// The contiguous-extent assumption, shown only for a FAT32 record: an exFAT
    /// record carries its own sentence in its notes, because the record says
    /// whether the stream was contiguous or fragmented.
    /// </summary>
    public string SelectedChainNote => _selected?.ChainNote ?? string.Empty;

    public bool SelectedHasChainNote => !string.IsNullOrEmpty(_selected?.ChainNote);

    public string SelectedCreated => _selected?.CreatedText ?? _loc.CommonNone;

    public string SelectedModified => _selected?.ModifiedText ?? _loc.CommonNone;

    public string SelectedMftChanged => _selected?.MftChangedText ?? _loc.CommonNone;

    public bool SelectedHasTimestamps => _selected?.HasTimestamps ?? false;

    /// <summary>FAT32 entries have no record-change time, so the row is hidden.</summary>
    public bool SelectedHasMftChanged =>
        !string.IsNullOrEmpty(_selected?.Record.MftChanged);

    /// <summary>Alternate data streams of the selected record, if it has any.</summary>
    public IReadOnlyList<StreamRowViewModel> SelectedStreams =>
        _selected?.StreamRows ?? Array.Empty<StreamRowViewModel>();

    public bool SelectedHasStreams => _selected?.HasStreams ?? false;

    public bool SelectedHasRefused => _selected?.HasRefused ?? false;

    public string SelectedRefusedReason => _selected?.RefusedReason ?? string.Empty;

    public bool SelectedCanExtract => _selected?.CanExtract ?? false;

    public RecoveryState SelectedState => _selected?.State ?? RecoveryState.NoData;

    public IReadOnlyList<Controls.RunSpan> SelectedRuns => _selected?.Runs ?? Array.Empty<Controls.RunSpan>();

    public string SelectedAddress => _selected?.Address ?? _loc.CommonNone;

    /// <summary>NTFS or FAT32, from the volume the engine reported.</summary>
    public string FilesystemText =>
        (_volume?.IsFat ?? false) ? _loc.MFat
        : (_volume?.IsExfat ?? false) ? _loc.MExfat
        : "NTFS";

    public string ImageExtentText => _volume is null
        ? _loc.CommonNone
        : $"0 – {CliScanEngine.FormatBytes(_volume.ImageSize)}";

    public string TakenNote => _loc.RecTakenNote;

    public string PreviewNote => _loc.RecPvNote;

    /// <summary>Load a finished scan: counts, rows, and the first row selected.</summary>
    public void Load(ScanOutcome outcome, string imageName)
    {
        _volume = outcome.Volume;
        _all.Clear();
        _intact = _partial = _overwritten = _unknown = _other = 0;
        foreach (var record in outcome.Records)
        {
            var row = new RecordRowViewModel(record, _volume, _loc);
            _all.Add(row);
            switch (row.State)
            {
                case RecoveryState.Intact:
                    _intact++;
                    break;
                case RecoveryState.Partial:
                    _partial++;
                    break;
                case RecoveryState.Overwritten:
                    _overwritten++;
                    break;
                case RecoveryState.Unknown:
                    _unknown++;
                    break;
                default:
                    _other++;
                    break;
            }
        }

        // Carved items: their own collection, and their own count. Nothing in
        // the verdict counters below touches them.
        CarvedRows.Clear();
        foreach (var item in outcome.Carved ?? Array.Empty<CarvedItem>())
        {
            CarvedRows.Add(new CarvedRowViewModel(item, _loc));
        }

        _carvedCount = CarvedRows.Count;
        _carvedComplete = CarvedRows.Count(r => r.IsComplete);
        Raise(nameof(HasCarved));
        Raise(nameof(CarvedHeaderText));
        Raise(nameof(CarvedNoteText));
        Raise(nameof(CarvedCountText));
        Raise(nameof(CarvedBandText));
        Raise(nameof(CarvedWhereText));

        _scope = _volume is null
            ? imageName
            : $"{imageName} · {FilesystemText} · {CliScanEngine.FormatBytes(_volume.ImageSize)}";
        Raise(nameof(ScopeText));
        Raise(nameof(TotalText));
        Raise(nameof(FreeText));
        Raise(nameof(PartialText));
        Raise(nameof(ClaimText));
        Raise(nameof(UnknownText));
        Raise(nameof(OtherText));
        Raise(nameof(FreeFraction));
        Raise(nameof(PartialFraction));
        Raise(nameof(ClaimFraction));
        Raise(nameof(UnknownFraction));
        Raise(nameof(HasBitmapLimit));
        Raise(nameof(BitmapLimitText));
        Raise(nameof(HasRecords));
        Raise(nameof(IsEmpty));
        Raise(nameof(EmptyTitle));
        Raise(nameof(EmptyDetail));
        Raise(nameof(ImageExtentText));
        ApplyFilter();
        // Open on the first record that actually has clusters, so the panel shows a
        // real position and verdict instead of an empty directory record.
        Selected = Rows.FirstOrDefault(r => r.HasRuns) ?? Rows.FirstOrDefault();
    }

    private double Fraction(int count) => _all.Count == 0 ? 0 : count / (double)_all.Count;

    private void ApplyFilter()
    {
        var search = _search.Trim();
        Rows.Clear();
        foreach (var row in _all)
        {
            if (row.State == RecoveryState.Intact && !_showFree)
            {
                continue;
            }

            if (row.State == RecoveryState.Partial && !_showPartial)
            {
                continue;
            }

            if (row.State == RecoveryState.Overwritten && !_showOverwritten)
            {
                continue;
            }

            if (row.State == RecoveryState.Unknown && !_showUnknown)
            {
                continue;
            }

            if (search.Length > 0 &&
                !row.Name.Contains(search, StringComparison.OrdinalIgnoreCase) &&
                !row.Path.Contains(search, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            Rows.Add(row);
        }

        Raise(nameof(VisibleText));
        Raise(nameof(ShowFree));
        Raise(nameof(ShowPartial));
        Raise(nameof(ShowOverwritten));
        Raise(nameof(ShowUnknown));
        if (_selected is not null && !Rows.Contains(_selected))
        {
            Selected = Rows.FirstOrDefault();
        }
    }

    private void RaiseSelection()
    {
        Raise(nameof(HasSelection));
        Raise(nameof(SelectedName));
        Raise(nameof(SelectedPath));
        Raise(nameof(SelectedSectorRange));
        Raise(nameof(SelectedExtent));
        Raise(nameof(SelectedLayout));
        Raise(nameof(SelectedRecord));
        Raise(nameof(SelectedOwner));
        Raise(nameof(SelectedConfidenceParts));
        Raise(nameof(SelectedStateTitle));
        Raise(nameof(SelectedVerdictDetail));
        Raise(nameof(SelectedEngineVerdict));
        Raise(nameof(SelectedAction));
        Raise(nameof(SelectedNotes));
        Raise(nameof(SelectedHasNotes));
        Raise(nameof(SelectedRecordLabel));
        Raise(nameof(SelectedChainNote));
        Raise(nameof(SelectedHasChainNote));
        Raise(nameof(SelectedCreated));
        Raise(nameof(SelectedModified));
        Raise(nameof(SelectedMftChanged));
        Raise(nameof(SelectedHasTimestamps));
        Raise(nameof(SelectedHasMftChanged));
        Raise(nameof(SelectedStreams));
        Raise(nameof(SelectedHasStreams));
        Raise(nameof(SelectedHasRefused));
        Raise(nameof(SelectedRefusedReason));
        Raise(nameof(SelectedHasJournal));
        Raise(nameof(SelectedJournalTitle));
        Raise(nameof(SelectedJournalNote));
        Raise(nameof(SelectedJournalDeletedAt));
        Raise(nameof(SelectedJournalReasons));
        Raise(nameof(SelectedJournalEarlierNames));
        Raise(nameof(SelectedHasEarlierNames));
        Raise(nameof(SelectedIsCarved));
        Raise(nameof(SelectionText));
        Raise(nameof(ShowRecordPanel));
        Raise(nameof(CarvedFormat));
        Raise(nameof(CarvedOffset));
        Raise(nameof(CarvedSize));
        Raise(nameof(CarvedHash));
        Raise(nameof(CarvedState));
        Raise(nameof(CarvedNote));
        Raise(nameof(CarvedAction));
        Raise(nameof(CarvedCanExtract));
        Raise(nameof(SelectedCanExtract));
        Raise(nameof(SelectedState));
        Raise(nameof(SelectedRuns));
        Raise(nameof(SelectedAddress));
    }
}
