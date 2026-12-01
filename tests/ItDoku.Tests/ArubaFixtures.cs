using System.Collections.Concurrent;
using System.Text.Json;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Nachgebauter Aruba-Controller mit AOS 8 (REST-API an 4343): Anmelden per Formular, Show-Befehle als JSON-Tabellen, Abmelden.
/// Formate nach dem „AOS-8.x API Guide“ des Herstellers, Spaltennamen nach der CLI; anonymisiert. Die Antworten enthalten
/// bewusst Geheimnisse (Kennwort-Hash, RADIUS-Schlüssel), damit die Tests zeigen, dass keins davon übernommen wird.
/// </summary>
internal sealed class ArubaOs8Fake
{
    public const string User = "zzzqa-read";
    public const string Password = "ZZZQA-Kennwort&=+\"x";
    public const string Uid = "zzzqaUID0123456789abcdef";
    public const string Csrf = "MjEwNmZZZQAtNTQzNy00OGFk";

    public static readonly string[] Secrets = ["ZZZQA-mgmt-hash", "ZZZQA-radius-key", "ZZZQA-userdb-kennwort"];

    public ConcurrentQueue<(string Method, string Path, string Query, string Raw)> Requests { get; } = new();
    public ConcurrentQueue<string> Responses { get; } = new();

    /// <summary>Eigene Antwort je Befehl (z. B. „show vlan“); null heißt die normale Antwort.</summary>
    public Func<string, string?>? Override { get; set; }

    /// <summary>Antwort auf die Anmeldung statt der normalen (z. B. ein anderer Dienst am Port).</summary>
    public string? LoginOverride { get; set; }

    /// <summary>Anzahl der nächsten Show-Befehle, die mit 401 antworten (Sitzung abgelaufen).</summary>
    public int ExpireNext { get; set; }

    /// <summary>Ältere Version: kein CSRF-Token in der Anmeldeantwort.</summary>
    public bool NoCsrf { get; set; }

    /// <summary>Nur die erste Anmeldung liefert ein CSRF-Token (danach wie eine ältere Version).</summary>
    public bool CsrfOnlyFirst { get; set; }

    public int Logins { get; private set; }

    public string Respond(string raw)
    {
        var response = RespondCore(raw);
        Responses.Enqueue(response);
        return response;
    }

    private string RespondCore(string raw)
    {
        var line = raw.Split("\r\n", 2)[0].Split(' ');
        var (method, target) = (line[0], line[1]);
        var path = target.Split('?', 2)[0];
        var query = target.Contains('?') ? target.Split('?', 2)[1] : "";
        Requests.Enqueue((method, path, query, raw));
        var head = raw.Split("\r\n\r\n", 2)[0];
        string? Header(string name) => head.Split("\r\n").FirstOrDefault(h => h.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim();

        if (method == "POST" && path == "/v1/api/login")
        {
            if (LoginOverride is { } own) return own;
            var form = raw.Split("\r\n\r\n", 2)[1].Split('&').Select(p => p.Split('=', 2)).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1].Replace('+', ' ')));
            if (form.GetValueOrDefault("username") != User || form.GetValueOrDefault("password") != Password)
                return Json(200, """{"_global_result":{"status":"1","status_str":"Unauthorized request, authentication failed"}}""");
            Logins++;
            if (CsrfOnlyFirst && Logins > 1) NoCsrf = true;
            return Json(200, NoCsrf
                ? $$$"""{"_global_result":{"status":"0","status_str":"You've logged in successfully.","UIDARUBA":"{{{Uid}}}"}}"""
                : $$$"""{"_global_result":{"status":"0","status_str":"You've logged in successfully.","UIDARUBA":"{{{Uid}}}","X-CSRF-Token":"{{{Csrf}}}"}}""");
        }
        if (method == "GET" && path == "/v1/api/logout")
            return Json(200, """{"_global_result":{"status":"0","status_str":"You've logged out successfully."}}""");
        if (method != "GET" || path != "/v1/configuration/showcommand") return TestHttpServer.Response(404, "<html>nicht hier</html>");
        if (Header("Cookie") != "SESSION=" + Uid || (!NoCsrf && Header("X-CSRF-Token") != Csrf))
            return Json(401, """{"_global_result":{"status":"1","status_str":"Unauthorized request"}}""");
        if (ExpireNext > 0)
        {
            ExpireNext--;
            return Json(401, """{"_global_result":{"status":"1","status_str":"Session expired"}}""");
        }
        var command = Uri.UnescapeDataString(query.Split('&').First(p => p.StartsWith("command=", StringComparison.Ordinal))["command=".Length..].Replace('+', ' '));
        if (Override?.Invoke(command) is { } response) return response;
        return command switch
        {
            "show version" => Json(200, """
                {"_data":["Aruba Operating System Software.\nArubaOS (MODEL: Aruba7010), Version 8.10.0.7\nWebsite: http://www.arubanetworks.com",
                          "Compiled on 2023-06-01 by p4build"]}
                """),
            "show hostname" => Json(200, """{"_data":["Hostname is zzzqa-mc1"]}"""),
            "show switches" => Json(200, """
                {"All Switches":[
                  {"IP Address":"192.0.2.2","IPv6 Address":null,"Name":"zzzqa-mc1","Location":"Building1.floor1","Type":"MD","Model":"Aruba7010",
                   "Version":"8.10.0.7_86460","Status":"up","Configuration State":"UPDATE SUCCESSFUL","Config Sync Time (sec)":"0","Config ID":"52"},
                  {"IP Address":"192.0.2.3","IPv6 Address":null,"Name":"zzzqa-mc2","Location":"Building1.floor1","Type":"MD","Model":"Aruba7010",
                   "Version":"8.10.0.7_86460","Status":"down","Configuration State":"UPDATE SUCCESSFUL","Config Sync Time (sec)":"0","Config ID":"52"}],
                 "_meta":["IP Address","IPv6 Address","Name","Location","Type","Model","Version","Status","Configuration State","Config Sync Time (sec)","Config ID"]}
                """),
            "show ap database long" => Json(200, """
                {"AP Database":[
                  {"Name":"zzzqa-ap-flur","Group":"ZZZQA-Zentrale","AP Type":"515","IP Address":"192.0.2.21","Status":"Up 3d:4h:5m:6s","Flags":null,
                   "Switch IP":"192.0.2.2","Standby IP":"0.0.0.0","Wired MAC Address":"02:00:00:00:00:21","Serial #":"ZZZQA0021","Port":"N/A","FQLN":null,"Outer IP":"N/A","User":null},
                  {"Name":"zzzqa-ap-lager","Group":"ZZZQA-Lager","AP Type":"305","IP Address":"192.0.2.22","Status":"Down","Flags":"N",
                   "Switch IP":"192.0.2.2","Standby IP":"0.0.0.0","Wired MAC Address":"02:00:00:00:00:22","Serial #":"ZZZQA0022","Port":"N/A","FQLN":null,"Outer IP":"N/A","User":null}],
                 "_data":["Flags: N = Duplicate name"],"_meta":["Name","Group","AP Type","IP Address","Status","Flags","Switch IP","Standby IP","Wired MAC Address","Serial #"]}
                """),
            "show ap essid" => Json(200, """
                {"ESSID Summary":[
                  {"ESSID":"ZZZQA Büro","APs":"2","Clients":"7","VLAN(s)":"10","Encryption":"wpa2-psk-aes"},
                  {"ESSID":"ZZZQA Gast","APs":"2","Clients":"0","VLAN(s)":"30","Encryption":"opensystem"},
                  {"ESSID":"ZZZQA Alt","APs":"1","Clients":"0","VLAN(s)":"10,20","Encryption":"wpa-tkip"},
                  {"ESSID":"ZZZQA Radius","APs":"2","Clients":"1","VLAN(s)":"40","Encryption":"wpa3-aes-gcm-256"}],
                 "_meta":["ESSID","APs","Clients","VLAN(s)","Encryption"]}
                """),
            "show vlan" => Json(200, """
                {"VLAN CONFIGURATION":[
                  {"VLAN":"1","Description":"Default","Ports":"GE0/0/0-1","AAA Profile":"N/A","Option-82":"Disabled"},
                  {"VLAN":"30","Description":"ZZZQA-Gast","Ports":"","AAA Profile":"N/A","Option-82":"Disabled"}],
                 "_meta":["VLAN","Description","Ports","AAA Profile","Option-82"]}
                """),
            "show aaa authentication-server radius" => Json(200, """
                {"RADIUS Server List":[
                  {"Name":"ZZZQA-NPS","FQDN":"","IP address":"192.0.2.10","AuthPort":"1812","AcctPort":"1813","Retries":"3","Timeout":"5",
                   "Key":"ZZZQA-radius-key","Inservice":"Yes"}],
                 "_data":["Total Servers: 1"]}
                """),
            "show mgmt-user" => Json(200, """
                {"Management User Table":[
                  {"USER":"zzzqa-admin","PASSWD":"ZZZQA-mgmt-hash","ROLE":"root","STATUS":"ACTIVE"},
                  {"USER":"zzzqa-read","PASSWD":"********","ROLE":"read-only","STATUS":"ACTIVE"}]}
                """),
            // Steht nicht auf der Freigabeliste; die Antwort gäbe Kennwörter im Klartext heraus (laut Handbuch).
            "show local-userdb" => Json(200, """{"User Summary":[{"Name":"zzzqa","Password":"ZZZQA-userdb-kennwort"}]}"""),
            _ => Json(200, """{"_global_result":{"status":"1","status_str":"Invalid command"}}"""),
        };
    }

    public static string Json(int status, string body) => TestHttpServer.Response(status, body);
}

/// <summary>
/// Nachgebauter virtueller Controller von Aruba Instant (REST-API an 4343): Show-Befehle ohne Sitzung beantwortet er mit einem
/// Fehler (Erkennung), Anmelden mit JSON, Ausgabe als Text. Formate nach dem „Instant AOS-8.12.0.x REST API Guide“; anonymisiert.
/// </summary>
internal sealed class ArubaInstantFake
{
    public const string User = "zzzqa-read";
    public const string Password = "ZZZQA-Instant\"\\x";
    public const string Sid = "KT27ZZZQAyqGdrZzv7N0";

    /// <summary>Sitzungskennung, die die Anmeldung meldet (Gegenprobe: eine in unerwarteter Form).</summary>
    public string LoginSid { get; set; } = Sid;

    public ConcurrentQueue<(string Method, string Path, string Query, string Raw)> Requests { get; } = new();
    public ConcurrentQueue<string> Responses { get; } = new();

    /// <summary>Antwort auf den Befehl ohne Sitzung (Erkennung) statt der normalen.</summary>
    public string? ProbeOverride { get; set; }

    /// <summary>Eigene Antwort je Befehl; null heißt die normale Antwort.</summary>
    public Func<string, string?>? Override { get; set; }

    /// <summary>Anzahl der nächsten Befehle, die „Invalid session id“ melden (Sitzung abgelaufen).</summary>
    public int ExpireNext { get; set; }

    public int Logins { get; private set; }

    public string Respond(string raw)
    {
        var response = RespondCore(raw);
        Responses.Enqueue(response);
        return response;
    }

    private string RespondCore(string raw)
    {
        var line = raw.Split("\r\n", 2)[0].Split(' ');
        var (method, target) = (line[0], line[1]);
        var path = target.Split('?', 2)[0];
        var query = target.Contains('?') ? target.Split('?', 2)[1] : "";
        Requests.Enqueue((method, path, query, raw));
        var body = raw.Split("\r\n\r\n", 2)[1];

        if (method == "POST" && path == "/rest/login")
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.GetProperty("user").GetString() != User || doc.RootElement.GetProperty("passwd").GetString() != Password)
                return Json("""{"Status":"Failed","Error message":"Login failed"}""");
            Logins++;
            return Json(JsonSerializer.Serialize(new Dictionary<string, string> { ["Status"] = "Success", ["sid"] = LoginSid }));
        }
        if (method == "POST" && path == "/rest/logout") return Json("""{"Status":"Success","message":"Logout successful"}""");
        if (method != "GET" || path != "/rest/show-cmd") return TestHttpServer.Response(404, "<html>nicht hier</html>");
        var parameters = query.Split('&').Select(p => p.Split('=', 2)).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1]));
        var command = parameters["cmd"];
        if (!parameters.TryGetValue("sid", out var sid))
            return ProbeOverride ?? Json("""{"Status":"Failed","Status-code":1,"Error message":"Invalid session id"}""");
        if (sid != Sid || ExpireNext > 0)
        {
            if (ExpireNext > 0) ExpireNext--;
            return Json("""{"Status":"Failed","Status-code":1,"Error message":"Invalid session id"}""");
        }
        if (Override?.Invoke(command) is { } own) return own;
        return command switch
        {
            "show version" => Output(command, "Aruba Operating System Software.\nArubaOS (MODEL: 515), Version 8.12.0.1\nWebsite: http://www.arubanetworks.com"),
            "show aps" => Output(command, Aps),
            "show network" => Output(command, Networks),
            _ => Json("""{"Status":"Failed","Status-code":6,"Error message":"cli output: \n\nCOMMAND=x\n% Parse error.\n"}"""),
        };
    }

    // Wie im Beispiel des Herstellers: Werte nur durch Leerraum getrennt, nicht unter ihrer Spalte.
    public static string Aps => """
        2 Access Points
        ---------------
        Name IP Address        Mode Spectrum Clients Type               IPv6 Address Mesh Role Zone Serial # radio0 Channel
        ---- ----------        ---- -------- ------- ----               ------------ --------- ---- -------- --------------
        zzzqa-ap1       192.0.2.31* access disable 4       515(indoor) --                  N/A                          -    ZZZQA0031 36
        zzzqa-ap2 192.0.2.32 access disable 0            505(indoor) --                  N/A                          -        ZZZQA0032 1

        """;

    // Ausgerichtete Spalten; ein Wert mit Leerzeichen („ZZZQA Büro“, „VLAN 30“) wird an den Spaltenanfängen getrennt.
    public static string Networks => Table("Networks",
        ["Profile Name", "ESSID", "Clients", "Type", "Band", "Authentication Method", "Key Management", "IP Assignment", "Status"],
        ["zzzqa-buero", "ZZZQA Büro", "3", "employee", "all", "802.1x", "wpa2-aes", "default", "Enabled"],
        ["zzzqa-gast", "ZZZQA-Gast", "0", "guest", "all", "None", "None", "VLAN 30", "Enabled"],
        ["zzzqa-alt", "ZZZQA-Alt", "0", "employee", "2.4", "None", "wpa-psk-tkip", "default", "Disabled"],
        ["zzzqa-psk", "ZZZQA-PSK", "1", "employee", "5.0", "None", "wpa3-sae-aes", "default", "Enabled"]);

    /// <summary>Tabelle wie die CLI: Titel, Kopf, Striche, Spalten mit zwei Leerzeichen Abstand.</summary>
    public static string Table(string title, string[] header, params string[][] rows)
    {
        var widths = header.Select((h, i) => Math.Max(h.Length, rows.Select(r => r[i].Length).DefaultIfEmpty(0).Max())).ToArray();
        string Line(IEnumerable<string> cells) => string.Join("  ", cells.Select((c, i) => c.PadRight(widths[i]))).TrimEnd();
        return string.Join("\n", new[] { title, new string('-', title.Length), Line(header), Line(widths.Select(w => new string('-', w))) }
            .Concat(rows.Select(Line))) + "\n";
    }

    public static string Output(string command, string text) => Json(JsonSerializer.Serialize(new Dictionary<string, object>
    {
        ["Status"] = "Success",
        ["Status-code"] = 0,
        ["CLI Command executed"] = command,
        ["IAP IP address"] = "127.0.0.1",
        ["Command output"] = $"cli output:\nCOMMAND={command}\n\r\n{text.Replace("\n", "\r\n", StringComparison.Ordinal)}",
    }));

    public static string Json(string body) => TestHttpServer.Response(200, body);
}
