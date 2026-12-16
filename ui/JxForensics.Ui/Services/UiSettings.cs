using System;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace JxForensics.Ui.Services;

/// <summary>
/// The settings file's shape, serialised by generated code rather than by
/// reflection.
///
/// The shipping build is published trimmed, and a trimmed application turns
/// reflection-based System.Text.Json off: the first launch of a trimmed build
/// died in <see cref="UiSettings.Load"/> before the window appeared. A source
/// generated context keeps the file format and removes the reflection, which is
/// also what the trimmer was warning about.
/// </summary>
[JsonSerializable(typeof(UiSettings))]
internal sealed partial class UiSettingsJsonContext : JsonSerializerContext
{
}

/// <summary>
/// What the app remembers between runs: one small JSON file in the platform's
/// per-user config directory. A missing, unreadable or half-written file is not
/// an error, it just means the defaults.
/// </summary>
public sealed class UiSettings
{
    /// <summary>
    /// The language to start in. A machine set to Arabic opens in Arabic; every
    /// other machine opens in the language it is set to when this build speaks
    /// it, and in English when it does not. The app used to open in Arabic
    /// whatever the machine said, which is a mirrored interface with no way out
    /// for anyone who does not read it.
    /// </summary>
    public string Language { get; set; } = DefaultLanguage();

    /// <summary>The machine's own language, when this build speaks it.</summary>
    public static string DefaultLanguage()
    {
        foreach (var culture in new[] { CultureInfo.CurrentUICulture, CultureInfo.CurrentCulture })
        {
            var code = culture?.TwoLetterISOLanguageName;
            if (string.IsNullOrEmpty(code))
            {
                continue;
            }

            switch (code)
            {
                case "ar":
                case "en":
                case "fr":
                case "es":
                case "de":
                case "ru":
                case "zh":
                case "tr":
                    return code;
            }
        }

        return "en";
    }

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
                var read = JsonSerializer.Deserialize(
                    File.ReadAllText(file), UiSettingsJsonContext.Default.UiSettings);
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
            File.WriteAllText(
                FilePath, JsonSerializer.Serialize(this, UiSettingsJsonContext.Default.UiSettings));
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
