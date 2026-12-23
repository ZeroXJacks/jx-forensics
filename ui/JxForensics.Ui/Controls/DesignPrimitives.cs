using System;
using System.Collections.Generic;
using System.Globalization;
using Avalonia;
using Avalonia.Animation;
using Avalonia.Animation.Easings;
using Avalonia.Controls;
using Avalonia.Media;
using JxForensics.Ui.Models;

namespace JxForensics.Ui.Controls;

/// <summary>One extent as the rail and the map draw it: a slice of the image.</summary>
public readonly record struct RunSpan(double Start, double Width, bool Broken, bool Partly);

/// <summary>
/// The verdict rule: a 3px mark whose geometry, not its colour, says what
/// happened. Solid means the clusters are still free, a split rule means part of
/// the data is gone, and a broken rule means the clusters belong to another file
/// now. Colour-blind, and legible at 3px.
/// </summary>
public sealed class VerdictRule : Control
{
    public static readonly StyledProperty<RecoveryState> StateProperty =
        AvaloniaProperty.Register<VerdictRule, RecoveryState>(nameof(State));

    public static readonly StyledProperty<IBrush?> InkProperty =
        AvaloniaProperty.Register<VerdictRule, IBrush?>(nameof(Ink));

    public static readonly StyledProperty<IBrush?> MutedProperty =
        AvaloniaProperty.Register<VerdictRule, IBrush?>(nameof(Muted));

    static VerdictRule() => AffectsRender<VerdictRule>(StateProperty, InkProperty, MutedProperty);

    public RecoveryState State
    {
        get => GetValue(StateProperty);
        set => SetValue(StateProperty, value);
    }

    public IBrush? Ink
    {
        get => GetValue(InkProperty);
        set => SetValue(InkProperty, value);
    }

    public IBrush? Muted
    {
        get => GetValue(MutedProperty);
        set => SetValue(MutedProperty, value);
    }

    public override void Render(DrawingContext context)
    {
        var ink = Ink ?? Brushes.Black;
        var muted = Muted ?? Brushes.Gray;
        var w = Bounds.Width;
        var h = Bounds.Height;
        if (w <= 0 || h <= 0)
        {
            return;
        }

        var pen = new Pen(ink, w);
        switch (State)
        {
            case RecoveryState.Intact:
                context.FillRectangle(ink, new Rect(0, 0, w, h));
                break;
            case RecoveryState.Partial:
                // two thirds of the mark, with a gap where the data is gone
                context.FillRectangle(ink, new Rect(0, 0, w, h * 0.38));
                context.FillRectangle(ink, new Rect(0, h * 0.62, w, h * 0.38));
                break;
            case RecoveryState.Overwritten:
                // 5 on, 4 off, drawn at the design's .55 opacity
                using (context.PushOpacity(0.55))
                {
                    var dashed = new Pen(muted, w, new DashStyle(new double[] { 5.0 / w, 4.0 / w }, 0));
                    context.DrawLine(dashed, new Point(w / 2, 0), new Point(w / 2, h));
                }

                break;
            case RecoveryState.Unknown:
                // A dotted frame: nothing is claimed in either direction. It is
                // not the solid frame of Refused (the content is there and this
                // build will not hand it over) and not the dashed middle of
                // Overwritten (the clusters are someone else's).
                var dotted = new Pen(muted, Math.Max(1, w / 3), new DashStyle(new double[] { 1.0, 1.0 }, 0));
                var dottedInset = dotted.Thickness / 2;
                context.DrawRectangle(
                    null,
                    dotted,
                    new Rect(
                        dottedInset,
                        dottedInset,
                        Math.Max(0, w - dotted.Thickness),
                        Math.Max(0, h - dotted.Thickness)));
                break;
            case RecoveryState.Resident:
                using (context.PushOpacity(0.45))
                {
                    context.FillRectangle(ink, new Rect(0, 0, w, h));
                }

                break;
            case RecoveryState.Refused:
                // an outline, not a fill: the content is there, and this build
                // will not hand it over. Solid would read as recoverable.
                var frame = new Pen(muted, Math.Max(1, w / 3));
                var inset = frame.Thickness / 2;
                context.DrawRectangle(
                    null,
                    frame,
                    new Rect(inset, inset, Math.Max(0, w - frame.Thickness), Math.Max(0, h - frame.Thickness)));
                break;
            default:
                using (context.PushOpacity(0.35))
                {
                    var hair = new Pen(muted, Math.Max(1, w / 3));
                    context.DrawLine(hair, new Point(w / 2, 0), new Point(w / 2, h));
                }

                break;
        }
    }
}

/// <summary>
/// The provenance rail: the record's runs as ticks along the whole image, so a
/// fragmented record shows as several marks, and a run that was handed to
/// another file shows as a broken one. The hex address below is the record's
/// first sector, the same number a hex viewer is opened at.
/// </summary>
public sealed class ProvenanceRail : Control
{
    public static readonly StyledProperty<IReadOnlyList<RunSpan>?> RunsProperty =
        AvaloniaProperty.Register<ProvenanceRail, IReadOnlyList<RunSpan>?>(nameof(Runs));

    public static readonly StyledProperty<string?> AddressProperty =
        AvaloniaProperty.Register<ProvenanceRail, string?>(nameof(Address));

    public static readonly StyledProperty<IBrush?> InkProperty =
        AvaloniaProperty.Register<ProvenanceRail, IBrush?>(nameof(Ink));

    public static readonly StyledProperty<IBrush?> MutedProperty =
        AvaloniaProperty.Register<ProvenanceRail, IBrush?>(nameof(Muted));

    public static readonly StyledProperty<IBrush?> LineProperty =
        AvaloniaProperty.Register<ProvenanceRail, IBrush?>(nameof(Line));

    static ProvenanceRail()
    {
        AffectsRender<ProvenanceRail>(RunsProperty, AddressProperty, InkProperty, MutedProperty, LineProperty);
        AffectsMeasure<ProvenanceRail>(AddressProperty);
    }

    public IReadOnlyList<RunSpan>? Runs
    {
        get => GetValue(RunsProperty);
        set => SetValue(RunsProperty, value);
    }

    public string? Address
    {
        get => GetValue(AddressProperty);
        set => SetValue(AddressProperty, value);
    }

    public IBrush? Ink
    {
        get => GetValue(InkProperty);
        set => SetValue(InkProperty, value);
    }

    public IBrush? Muted
    {
        get => GetValue(MutedProperty);
        set => SetValue(MutedProperty, value);
    }

    public IBrush? Line
    {
        get => GetValue(LineProperty);
        set => SetValue(LineProperty, value);
    }

    protected override Size MeasureOverride(Size availableSize) =>
        new(double.IsInfinity(availableSize.Width) ? 126 : availableSize.Width, 6 + 3 + 10);

    public override void Render(DrawingContext context)
    {
        var ink = Ink ?? Brushes.Black;
        var muted = Muted ?? Brushes.Gray;
        var line = Line ?? Brushes.Gray;
        var w = Bounds.Width;
        const double trackH = 6;
        const double barH = 3;
        context.DrawLine(new Pen(line, 1), new Point(0, trackH - 0.5), new Point(w, trackH - 0.5));

        if (Runs is { Count: > 0 })
        {
            foreach (var run in Runs)
            {
                var x = run.Start * w;
                var width = Math.Max(1.5, run.Width * w);
                var y = trackH - barH;
                if (run.Broken)
                {
                    using (context.PushOpacity(0.5))
                    {
                        Dotted(context, muted, x, y, width, barH);
                    }
                }
                else if (run.Partly)
                {
                    // half the run is somebody else's data now: draw it split
                    var half = width / 2;
                    context.FillRectangle(ink, new Rect(x, y, Math.Max(1, half - 1), barH));
                    Dotted(context, muted, x + half + 1, y, Math.Max(1, half - 1), barH);
                }
                else
                {
                    context.FillRectangle(ink, new Rect(x, y, width, barH));
                }
            }
        }

        if (!string.IsNullOrEmpty(Address))
        {
            var text = new FormattedText(
                Address,
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                new Typeface("DejaVu Sans Mono"),
                8.5,
                muted);
            context.DrawText(text, new Point(0, trackH + 1));
        }
    }

    private static void Dotted(DrawingContext context, IBrush brush, double x, double y, double width, double height)
    {
        for (var px = x; px < x + width; px += 4)
        {
            context.FillRectangle(brush, new Rect(px, y, 1, height));
        }
    }
}

/// <summary>
/// The image map in the record panel: the whole volume as a box, quarter ticks,
/// and the record's extents inside it, drawn with the same broken geometry.
/// </summary>
public sealed class ImageMap : Control
{
    public static readonly StyledProperty<IReadOnlyList<RunSpan>?> RunsProperty =
        AvaloniaProperty.Register<ImageMap, IReadOnlyList<RunSpan>?>(nameof(Runs));

    public static readonly StyledProperty<IBrush?> InkProperty =
        AvaloniaProperty.Register<ImageMap, IBrush?>(nameof(Ink));

    public static readonly StyledProperty<IBrush?> MutedProperty =
        AvaloniaProperty.Register<ImageMap, IBrush?>(nameof(Muted));

    public static readonly StyledProperty<IBrush?> LineProperty =
        AvaloniaProperty.Register<ImageMap, IBrush?>(nameof(Line));

    public static readonly StyledProperty<IBrush?> SurfaceProperty =
        AvaloniaProperty.Register<ImageMap, IBrush?>(nameof(Surface));

    static ImageMap() => AffectsRender<ImageMap>(RunsProperty, InkProperty, MutedProperty, LineProperty, SurfaceProperty);

    public IReadOnlyList<RunSpan>? Runs
    {
        get => GetValue(RunsProperty);
        set => SetValue(RunsProperty, value);
    }

    public IBrush? Ink
    {
        get => GetValue(InkProperty);
        set => SetValue(InkProperty, value);
    }

    public IBrush? Muted
    {
        get => GetValue(MutedProperty);
        set => SetValue(MutedProperty, value);
    }

    public IBrush? Line
    {
        get => GetValue(LineProperty);
        set => SetValue(LineProperty, value);
    }

    public IBrush? Surface
    {
        get => GetValue(SurfaceProperty);
        set => SetValue(SurfaceProperty, value);
    }

    public override void Render(DrawingContext context)
    {
        var ink = Ink ?? Brushes.Black;
        var muted = Muted ?? Brushes.Gray;
        var line = Line ?? Brushes.Gray;
        var w = Bounds.Width;
        var h = Bounds.Height;
        context.FillRectangle(Surface ?? Brushes.Transparent, new Rect(0, 0, w, h));
        context.DrawRectangle(null, new Pen(line, 1), new Rect(0.5, 0.5, w - 1, h - 1));
        foreach (var t in new[] { 0.25, 0.5, 0.75 })
        {
            var x = w * t;
            context.DrawLine(new Pen(line, 1), new Point(x, 0), new Point(x, h));
        }

        if (Runs is null)
        {
            return;
        }

        foreach (var run in Runs)
        {
            var x = run.Start * w;
            var width = Math.Max(1.5, run.Width * w);
            var y = h / 2 - 3.5;
            if (run.Broken)
            {
                using (context.PushOpacity(0.45))
                {
                    for (var px = x; px < x + width; px += 3)
                    {
                        context.FillRectangle(muted, new Rect(px, y, 1, 7));
                    }
                }
            }
            else if (run.Partly)
            {
                for (var px = x; px < x + width; px += 4)
                {
                    context.FillRectangle(ink, new Rect(px, y, 2, 7));
                }
            }
            else
            {
                context.FillRectangle(ink, new Rect(x, y, width, 7));
            }
        }
    }
}

/// <summary>
/// The verdict band: one measurement of the whole scan, before any row. Three
/// segments, each with its own geometry, and the proportions are the data.
/// </summary>
public sealed class VerdictBand : Control
{
    public static readonly StyledProperty<double> FreeProperty =
        AvaloniaProperty.Register<VerdictBand, double>(nameof(Free));

    public static readonly StyledProperty<double> PartialProperty =
        AvaloniaProperty.Register<VerdictBand, double>(nameof(Partial));

    public static readonly StyledProperty<double> ClaimProperty =
        AvaloniaProperty.Register<VerdictBand, double>(nameof(Claim));

    /// <summary>
    /// Records the engine could not judge. They are drawn after the three data
    /// states, in their own pattern, because a band that silently left them out
    /// would make a damaged volume look like a clean one.
    /// </summary>
    public static readonly StyledProperty<double> UnknownProperty =
        AvaloniaProperty.Register<VerdictBand, double>(nameof(Unknown));

    public static readonly StyledProperty<IBrush?> InkProperty =
        AvaloniaProperty.Register<VerdictBand, IBrush?>(nameof(Ink));

    public static readonly StyledProperty<IBrush?> DangerProperty =
        AvaloniaProperty.Register<VerdictBand, IBrush?>(nameof(Danger));

    static VerdictBand()
    {
        AffectsRender<VerdictBand>(FreeProperty, PartialProperty, ClaimProperty, UnknownProperty, InkProperty, DangerProperty);
        HeightProperty.OverrideDefaultValue<VerdictBand>(9);
    }

    public double Free
    {
        get => GetValue(FreeProperty);
        set => SetValue(FreeProperty, value);
    }

    public double Partial
    {
        get => GetValue(PartialProperty);
        set => SetValue(PartialProperty, value);
    }

    public double Claim
    {
        get => GetValue(ClaimProperty);
        set => SetValue(ClaimProperty, value);
    }

    public double Unknown
    {
        get => GetValue(UnknownProperty);
        set => SetValue(UnknownProperty, value);
    }

    public IBrush? Ink
    {
        get => GetValue(InkProperty);
        set => SetValue(InkProperty, value);
    }

    public IBrush? Danger
    {
        get => GetValue(DangerProperty);
        set => SetValue(DangerProperty, value);
    }

    public override void Render(DrawingContext context)
    {
        var ink = Ink ?? Brushes.Black;
        var w = Bounds.Width;
        var h = Bounds.Height;
        if (w <= 0)
        {
            return;
        }

        var freeW = Math.Max(0, Math.Min(1, Free)) * w;
        var partW = Math.Max(0, Math.Min(1, Partial)) * w;
        var claimW = Math.Max(0, Math.Min(1, Claim)) * w;
        context.FillRectangle(ink, new Rect(0, 0, freeW, h));

        // 4 on, 3 off
        for (var x = freeW; x < freeW + partW; x += 7)
        {
            context.FillRectangle(ink, new Rect(x, 0, Math.Min(4, freeW + partW - x), h));
        }

        // 1.5 on, 4.5 off, at .55
        using (context.PushOpacity(0.55))
        {
            for (var x = freeW + partW; x < freeW + partW + claimW; x += 6)
            {
                context.FillRectangle(ink, new Rect(x, 0, Math.Min(1.5, freeW + partW + claimW - x), h));
            }
        }

        // Unknown: 1 on, 2 off, at .35, so it reads as a different texture from
        // both the taken clusters and the partly-taken sectors.
        var unknownW = Math.Max(0, Math.Min(1, Unknown)) * w;
        using (context.PushOpacity(0.35))
        {
            for (var x = freeW + partW + claimW; x < freeW + partW + claimW + unknownW; x += 3)
            {
                context.FillRectangle(
                    ink,
                    new Rect(x, 0, Math.Min(1, freeW + partW + claimW + unknownW - x), h));
            }
        }
    }
}

/// <summary>A 18x3 legend swatch that carries the same geometry as the band.</summary>
public sealed class BandSwatch : Control
{
    public enum Kind
    {
        Solid,
        Dashed,
        Dotted,
    }

    public static readonly StyledProperty<Kind> ShapeProperty =
        AvaloniaProperty.Register<BandSwatch, Kind>(nameof(Shape));

    public static readonly StyledProperty<IBrush?> InkProperty =
        AvaloniaProperty.Register<BandSwatch, IBrush?>(nameof(Ink));

    static BandSwatch()
    {
        AffectsRender<BandSwatch>(ShapeProperty, InkProperty);
        WidthProperty.OverrideDefaultValue<BandSwatch>(18);
        HeightProperty.OverrideDefaultValue<BandSwatch>(3);
    }

    public Kind Shape
    {
        get => GetValue(ShapeProperty);
        set => SetValue(ShapeProperty, value);
    }

    public IBrush? Ink
    {
        get => GetValue(InkProperty);
        set => SetValue(InkProperty, value);
    }

    public override void Render(DrawingContext context)
    {
        var ink = Ink ?? Brushes.Black;
        var w = Bounds.Width;
        var h = Bounds.Height;
        switch (Shape)
        {
            case Kind.Solid:
                context.FillRectangle(ink, new Rect(0, 0, w, h));
                break;
            case Kind.Dashed:
                for (var x = 0.0; x < w; x += 7)
                {
                    context.FillRectangle(ink, new Rect(x, 0, Math.Min(4, w - x), h));
                }

                break;
            default:
                using (context.PushOpacity(0.55))
                {
                    for (var x = 0.0; x < w; x += 6)
                    {
                        context.FillRectangle(ink, new Rect(x, 0, Math.Min(1.5, w - x), h));
                    }
                }

                break;
        }
    }
}

/// <summary>A hairline bar: confidence in a row, or a share in a list.</summary>
public sealed class FractionBar : Control
{
    public static readonly StyledProperty<double> ValueProperty =
        AvaloniaProperty.Register<FractionBar, double>(nameof(Value));

    public static readonly StyledProperty<IBrush?> InkProperty =
        AvaloniaProperty.Register<FractionBar, IBrush?>(nameof(Ink));

    public static readonly StyledProperty<IBrush?> TrackProperty =
        AvaloniaProperty.Register<FractionBar, IBrush?>(nameof(Track));

    public static readonly StyledProperty<double> ThicknessProperty =
        AvaloniaProperty.Register<FractionBar, double>(nameof(Thickness), 2);

    static FractionBar()
    {
        AffectsRender<FractionBar>(ValueProperty, InkProperty, TrackProperty, ThicknessProperty);
        WidthProperty.OverrideDefaultValue<FractionBar>(22);
        HeightProperty.OverrideDefaultValue<FractionBar>(2);
    }

    /// <summary>
    /// The bar eases to a new share instead of jumping, so a change of progress
    /// is seen as movement rather than as a value that was always there. Short
    /// enough to stay out of the way: 160ms, and only the share itself moves.
    /// </summary>
    public FractionBar()
    {
        Transitions = new Transitions
        {
            new DoubleTransition
            {
                Property = ValueProperty,
                Duration = TimeSpan.FromMilliseconds(160),
                Easing = new CubicEaseOut(),
            },
        };
    }

    public double Value
    {
        get => GetValue(ValueProperty);
        set => SetValue(ValueProperty, value);
    }

    public IBrush? Ink
    {
        get => GetValue(InkProperty);
        set => SetValue(InkProperty, value);
    }

    public IBrush? Track
    {
        get => GetValue(TrackProperty);
        set => SetValue(TrackProperty, value);
    }

    public double Thickness
    {
        get => GetValue(ThicknessProperty);
        set => SetValue(ThicknessProperty, value);
    }

    public override void Render(DrawingContext context)
    {
        var w = Bounds.Width;
        var h = Bounds.Height;
        context.FillRectangle(Track ?? Brushes.Gray, new Rect(0, 0, w, h));
        var v = Math.Max(0, Math.Min(1, Value));
        context.FillRectangle(Ink ?? Brushes.Black, new Rect(0, 0, w * v, h));
    }
}
