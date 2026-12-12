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
    private bool _showFree = true;
    private bool _showPartial = true;
    private bool _showOverwritten = true;
    private string _search = string.Empty;
    private int _intact;
    private int _partial;
    private int _overwritten;
    private int _other;
    private string _scope = string.Empty;

    public ResultsViewModel(Loc loc)
    {
        _loc = loc;
        ToggleFreeCommand = new RelayCommand(() => { _showFree = !_showFree; ApplyFilter(); });
        TogglePartialCommand = new RelayCommand(() => { _showPartial = !_showPartial; ApplyFilter(); });
        ToggleOverwrittenCommand = new RelayCommand(() => { _showOverwritten = !_showOverwritten; ApplyFilter(); });
        ClearFiltersCommand = new RelayCommand(() =>
        {
            _showFree = _showPartial = _showOverwritten = true;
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

    public ICommand ToggleFreeCommand { get; }

    public ICommand TogglePartialCommand { get; }

    public ICommand ToggleOverwrittenCommand { get; }

    public ICommand ClearFiltersCommand { get; }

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

    public RecordRowViewModel? Selected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value))
            {
                RaiseSelection();
            }
        }
    }

    public bool HasSelection => _selected is not null;

    public bool HasRecords => _all.Count > 0;

    public string ScopeText => _scope;

    public string TotalText => _all.Count.ToString("N0", CultureInfo.InvariantCulture);

    public string FreeText => _intact.ToString("N0", CultureInfo.InvariantCulture);

    public string PartialText => _partial.ToString("N0", CultureInfo.InvariantCulture);

    public string ClaimText => _overwritten.ToString("N0", CultureInfo.InvariantCulture);

    public string OtherText => _other.ToString("N0", CultureInfo.InvariantCulture);

    public double FreeFraction => Fraction(_intact);

    public double PartialFraction => Fraction(_partial);

    public double ClaimFraction => Fraction(_overwritten);

    /// <summary>"Selected 1 of 6" in one string, so word order is the translator's, not the layout's.</summary>
    public string SelectionText => string.Format(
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
        Rows.Any(r => r.PathFromJournal) ? _loc.MUsn : _loc.MMft;

    // --- selected record, for the panel on the right -------------------------

    public string SelectedName => _selected?.Name ?? _loc.CommonNone;

    public string SelectedPath => _selected?.Path ?? _loc.CommonNone;

    public string SelectedSectorRange => _selected?.SectorRange ?? _loc.CommonNone;

    public string SelectedExtent => _selected?.ExtentText ?? _loc.CommonNone;

    public string SelectedLayout => _selected?.LayoutText ?? _loc.CommonNone;

    public string SelectedRecord => _selected?.RecordText ?? _loc.CommonNone;

    public string SelectedOwner => _selected?.OwnerText ?? _loc.CommonNone;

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

    public bool SelectedCanExtract => _selected?.CanExtract ?? false;

    public RecoveryState SelectedState => _selected?.State ?? RecoveryState.NoData;

    public IReadOnlyList<Controls.RunSpan> SelectedRuns => _selected?.Runs ?? Array.Empty<Controls.RunSpan>();

    public string SelectedAddress => _selected?.Address ?? _loc.CommonNone;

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
        _intact = _partial = _overwritten = _other = 0;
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
                default:
                    _other++;
                    break;
            }
        }

        _scope = _volume is null
            ? imageName
            : $"{imageName} · NTFS · {CliScanEngine.FormatBytes(_volume.ImageSize)}";
        Raise(nameof(ScopeText));
        Raise(nameof(TotalText));
        Raise(nameof(FreeText));
        Raise(nameof(PartialText));
        Raise(nameof(ClaimText));
        Raise(nameof(OtherText));
        Raise(nameof(FreeFraction));
        Raise(nameof(PartialFraction));
        Raise(nameof(ClaimFraction));
        Raise(nameof(HasRecords));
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
        Raise(nameof(SelectedStateTitle));
        Raise(nameof(SelectedVerdictDetail));
        Raise(nameof(SelectedEngineVerdict));
        Raise(nameof(SelectedAction));
        Raise(nameof(SelectedNotes));
        Raise(nameof(SelectedHasNotes));
        Raise(nameof(SelectedHasJournal));
        Raise(nameof(SelectedJournalTitle));
        Raise(nameof(SelectedJournalNote));
        Raise(nameof(SelectedJournalDeletedAt));
        Raise(nameof(SelectedJournalReasons));
        Raise(nameof(SelectedJournalEarlierNames));
        Raise(nameof(SelectedHasEarlierNames));
        Raise(nameof(SelectedCanExtract));
        Raise(nameof(SelectedState));
        Raise(nameof(SelectedRuns));
        Raise(nameof(SelectedAddress));
    }
}
