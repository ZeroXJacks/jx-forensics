using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using Xunit;

/// <summary>
/// Starts the real desktop application and checks that it opens a window.
///
/// Every other test in this project renders the screens headlessly, which proves
/// the layout and the bindings but never starts the program a user double-clicks.
/// On Windows the CI runner has a desktop session, so this can do the whole
/// thing: find the executable the Release build produced, start it, wait for a
/// top-level window to appear, and close it again.
///
/// It is a no-op on Linux, where the UI job runs the headless tests only. On
/// Windows it fails rather than skips when the executable is missing, because a
/// missing executable is the finding: the build did not produce a runnable app.
/// </summary>
public class WindowsLaunchTests
{
    private static string? FindApp()
    {
        // Walk up from the test output directory to the repository root, then
        // look where the UI project builds to. The test project references the
        // UI project, so a Release build of the solution puts the apphost here.
        var root = AppContext.BaseDirectory;
        for (var i = 0; i < 8 && root is not null; i++)
        {
            foreach (var configuration in new[] { "Release", "Debug" })
            {
                foreach (var framework in new[] { "net9.0", "net9.0-windows" })
                {
                    var candidate = Path.Combine(
                        root, "ui", "JxForensics.Ui", "bin", configuration, framework,
                        "JxForensics.Ui.exe");
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
            }

            root = Path.GetDirectoryName(root.TrimEnd(Path.DirectorySeparatorChar));
        }

        return null;
    }

    [Fact]
    public void The_desktop_app_starts_and_opens_a_window()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // the headless render tests cover this on Linux
        }

        var app = FindApp();
        Assert.False(
            app is null,
            "the Release build should have produced JxForensics.Ui.exe under " +
            "ui/JxForensics.Ui/bin/<configuration>/<framework>/; the tests ran from " +
            AppContext.BaseDirectory);

        var start = new ProcessStartInfo(app!)
        {
            UseShellExecute = false,
            WorkingDirectory = Path.GetDirectoryName(app)!,
        };
        using var process = Process.Start(start);
        Assert.NotNull(process);

        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(45);
            while (DateTime.UtcNow < deadline)
            {
                if (process!.HasExited)
                {
                    Assert.Fail(
                        $"the app exited with code {process.ExitCode} before it opened a window");
                }

                process.Refresh();
                if (process.MainWindowHandle != IntPtr.Zero)
                {
                    break;
                }

                Thread.Sleep(500);
            }

            process!.Refresh();
            Assert.NotEqual(IntPtr.Zero, process.MainWindowHandle);
            Assert.False(
                string.IsNullOrWhiteSpace(process.MainWindowTitle),
                "the window should have a title");
            Assert.False(process.HasExited, "the app should still be running");
        }
        finally
        {
            if (!process!.HasExited)
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit(10_000);
            }
        }
    }
}
