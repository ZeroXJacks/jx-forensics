using System;
using System.IO;
using System.Text.Json;

namespace JxForensics.Ui.Services;

/// <summary>
/// What the app remembers between runs: one small JSON file in the platform's
/// per-user config directory. A missing, unreadable or half-written file is not
/// an error, it just means the defaults.
/// </summary>
public sealed class UiSettings
{
    public string Language { get; set; } = "ar";

    private static string Folder => Path.Combine(
        Environment.GetFolderPath(
            Environment.SpecialFolder.ApplicationData,
            Environment.SpecialFolderOption.DoNotVerify),
        "JX Forensics");

    public static string FilePath => Path.Combine(Folder, "settings.json");

    public static UiSettings Load()
    {
        try
        {
            var file = FilePath;
            if (File.Exists(file))
            {
                var read = JsonSerializer.Deserialize<UiSettings>(File.ReadAllText(file));
                if (read is not null)
                {
                    return read;
                }
            }
        }
        catch (IOException)
        {
            // unreadable settings are the defaults
        }
        catch (JsonException)
        {
            // a corrupt file is the defaults, not a crash on start
        }
        catch (UnauthorizedAccessException)
        {
            // same
        }

        return new UiSettings();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Folder);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(this));
        }
        catch (IOException)
        {
            // a settings file that cannot be written is not worth failing a run over
        }
        catch (UnauthorizedAccessException)
        {
            // same
        }
    }
}
