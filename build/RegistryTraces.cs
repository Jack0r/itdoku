// Durchsucht HKCU nach Begriffen (Schluessel, Wertnamen, Text- und Binaerwerte); genutzt von test-traces.ps1 und
// test-dialog-traces.ps1. Wird per Add-Type uebersetzt, gehoert zu keinem Projekt der Solution.
using System;
using System.Collections.Generic;
using System.Text;
using Microsoft.Win32;

public static class RegistryTraces
{
    // Schluessel "Pfad|Wertname|Daten" -> gekuerzte Anzeige, fuer alle Eintraege, die einen der Begriffe enthalten.
    public static Dictionary<string, string> Find(string[] needles)
    {
        var hits = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using (var root = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default))
            Walk(root, "HKCU", needles, hits, 0);
        return hits;
    }

    static bool Match(string s, string[] needles)
    {
        if (string.IsNullOrEmpty(s)) return false;
        foreach (var n in needles) if (s.IndexOf(n, StringComparison.OrdinalIgnoreCase) >= 0) return true;
        return false;
    }

    static string Rot13(string s)
    {
        var c = s.ToCharArray();
        for (var i = 0; i < c.Length; i++)
        {
            if (c[i] >= 'a' && c[i] <= 'z') c[i] = (char)('a' + (c[i] - 'a' + 13) % 26);
            else if (c[i] >= 'A' && c[i] <= 'Z') c[i] = (char)('A' + (c[i] - 'A' + 13) % 26);
        }
        return new string(c);
    }

    static string Text(object v)
    {
        if (v is string) return (string)v;
        if (v is string[]) return string.Join("\n", (string[])v);
        var b = v as byte[];
        if (b == null) return null;
        // Pfade stehen in Binaerwerten (ShellBags, MRU-Listen) als UTF-16, auch ab ungerader Stelle, oder als ASCII.
        var odd = b.Length > 1 ? Encoding.Unicode.GetString(b, 1, b.Length - 1) : "";
        return Encoding.Unicode.GetString(b) + "\n" + odd + "\n" + Encoding.ASCII.GetString(b);
    }

    static void Walk(RegistryKey key, string path, string[] needles, Dictionary<string, string> hits, int depth)
    {
        if (depth > 64) return;
        if (Match(path, needles)) hits[path + "|<Schluessel>"] = path;
        string[] names;
        try { names = key.GetValueNames(); } catch { names = new string[0]; }
        foreach (var name in names)
        {
            object v;
            try { v = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames); } catch { continue; }
            var data = Text(v);
            if (Match(path, needles) || Match(name, needles) || Match(Rot13(name), needles) || Match(data, needles))
            {
                var shown = (data ?? "").Replace("\0", "");
                if (shown.Length > 160) shown = shown.Substring(0, 160) + "...";
                hits[path + "|" + name + "|" + (data ?? "")] = path + " | " + name + " = " + shown;
            }
        }
        string[] subs;
        try { subs = key.GetSubKeyNames(); } catch { return; }
        foreach (var sub in subs)
        {
            RegistryKey child;
            try { child = key.OpenSubKey(sub, false); } catch { continue; }
            if (child == null) continue;
            using (child) Walk(child, path + "\\" + sub, needles, hits, depth + 1);
        }
    }
}
