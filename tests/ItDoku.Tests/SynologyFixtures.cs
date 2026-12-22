using System.Collections.Concurrent;
using System.Net;
using ItDoku.Tests.Support;

namespace ItDoku.Tests;

/// <summary>
/// Simulated Synology NAS with DSM 7 (Web API on entry.cgi, HTTPS): SYNO.API.Info without logon, logon via POST with a form,
/// then every request with _sid, logoff via GET. Errors as with DSM with HTTP 200 and a code in the JSON. Responses rebuilt
/// after py-synologydsm-api and N4S4 synology-api, anonymized. Decoys: dial-up password, credentials of a backup destination,
/// passphrase of a folder, email of a user, password in a description and text in error responses.
/// </summary>
internal sealed class SynologyFake
{
    public const string User = "zzzqa-itdoku";

    /// <summary>With space, "&amp;", "=", quotes and backslash: checks the form encoding.</summary>
    public const string Password = "ZZZQA-Syn: \"Pass=word&\\";

    public const string Sid = "ZZZQAsid0123456789abcdefghijklmnopqrstuvwxyzABCDEF";
    public const string Serial = "ZZZQA0920";

    public static readonly string[] Secrets =
        ["ZZZQA-ppp-secret", "ZZZQA-backup-secret", "ZZZQA-share-secret", "zzzqa-mail@example.invalid", "ZZZQA-desc-secret", "ZZZQA-echo-secret", "ZZZQA-user-secret", "ZZZQA-task-secret", "ZZZQA-fw-secret"];

    public ConcurrentQueue<(string Method, string Api, string Query, string Body, string Raw)> Requests { get; } = new();
    public ConcurrentQueue<string> Responses { get; } = new();

    /// <summary>Custom response per API name ("SYNO.Core.Share"), plus "info" and "login"; null means the normal one.</summary>
    public Func<string, string?>? Override { get; set; }

    public string SystemSerial { get; set; } = Serial;

    public static string Ok(string data) => Json($$$"""{"success":true,"data":{{{data}}}}""");

    /// <summary>Error as with DSM (HTTP 200); the text is a decoy, ITDoku only takes over the code.</summary>
    public static string Error(int code) => Json($$$$"""{"success":false,"error":{"code":{{{{code}}}},"errors":{"msg":"ZZZQA-echo-secret"}}}""");

    public static string Json(string body, int status = 200) => TestHttpServer.Response(status, body, ["Content-Type: application/json"]);

    public string Respond(string raw)
    {
        var response = RespondCore(raw);
        Responses.Enqueue(response);
        return response;
    }

    private static Dictionary<string, string> Form(string text) => text.Split('&', StringSplitOptions.RemoveEmptyEntries)
        .Select(p => p.Split('=', 2)).Where(p => p.Length == 2)
        .GroupBy(p => WebUtility.UrlDecode(p[0])).ToDictionary(g => g.Key, g => WebUtility.UrlDecode(g.Last()[1]), StringComparer.Ordinal);

    private string RespondCore(string raw)
    {
        var line = raw.Split("\r\n", 2)[0].Split(' ');
        var (method, target) = (line[0], line[1]);
        var path = target.Split('?', 2)[0];
        var query = target.Contains('?') ? target.Split('?', 2)[1] : "";
        var body = raw.Split("\r\n\r\n", 2) is [_, var b] ? b : "";
        var q = Form(query);
        var api = q.GetValueOrDefault("api", "?");
        Requests.Enqueue((method, api, query, body, raw));
        if (path != "/webapi/entry.cgi") return TestHttpServer.Response(404, "<html>not here</html>");

        if (api == "SYNO.API.Info") return Override?.Invoke("info") ?? Ok(Info);
        if (api == "SYNO.API.Auth" && q.GetValueOrDefault("method") == "login")
        {
            if (Override?.Invoke("login") is { } login) return login;
            var form = Form(body);
            return method == "POST" && form.GetValueOrDefault("account") == User && form.GetValueOrDefault("passwd") == Password
                   && form.GetValueOrDefault("format") == "sid"
                ? Ok($$$"""{"sid":"{{{Sid}}}","did":"ZZZQA-did","is_portal_port":false}""")
                : Error(400);
        }
        if (q.GetValueOrDefault("_sid") != Sid) return Error(119);
        if (api == "SYNO.API.Auth" && q.GetValueOrDefault("method") == "logout") return Json("""{"success":true}""");
        if (Override?.Invoke(api) is { } answer) return answer;
        return api switch
        {
            "SYNO.DSM.Info" => Ok($$$"""
                {"model":"DS920+","ram":4096,"serial":"{{{SystemSerial}}}","temperature":40,"uptime":864000,"version":"72806",
                 "version_string":"DSM 7.2.2-72806 Update 3"}
                """),
            "SYNO.Core.System" => Ok($$$"""
                {"firmware_ver":"DSM 7.2.2-72806 Update 3","ntp_server":"192.0.2.123","enabled_ntp":true,"time_zone":"Amsterdam",
                 "time_zone_desc":"(GMT+01:00) Amsterdam, Berlin","serial":"{{{SystemSerial}}}","model":"DS920+"}
                """),
            "SYNO.Storage.CGI.Storage" => Ok("""
                {"disks":[{"id":"sata1","name":"Disk 1","longName":"Drive 1","vendor":"ZZZQA","model":"HDD8000","serial":"ZZZQADSK1","firm":"ZZ01",
                   "size_total":"8001563222016","diskType":"SATA","status":"normal","smart_status":"normal","temp":35,
                   "exceed_bad_sector_thr":false,"below_remain_life_thr":false},
                  {"id":"sata2","name":"Disk 2","longName":"Drive 2","vendor":"ZZZQA","model":"HDD8000","serial":"ZZZQADSK2","firm":"ZZ01",
                   "size_total":"8001563222016","diskType":"SATA","status":"crashed","smart_status":"failing","temp":41,
                   "exceed_bad_sector_thr":true,"below_remain_life_thr":false}],
                 "storagePools":[{"id":"reuse_1","device_type":"shr_with_1_disk_protect","status":"degraded",
                   "size":{"total":"7996785590272","used":"7000000000000"},"disks":["sata1","sata2"]}],
                 "volumes":[{"id":"volume_1","vol_path":"/volume1","pool_path":"reuse_1","fs_type":"btrfs","status":"normal",
                   "size":{"total":"7676149809152","used":"1099511627776"}}]}
                """),
            // "Kennwort" stays German in the free texts: the redaction must recognize the German word.
            "SYNO.Core.Share" => Ok("""
                {"shares":[{"name":"zzzqa-data","vol_path":"/volume1","desc":"Filing Kennwort: ZZZQA-desc-secret","hidden":false,"encryption":0,
                   "enable_recycle_bin":true,"share_quota":0,"support_snapshot":true,"enc_passphrase":"ZZZQA-share-secret"},
                  {"name":"zzzqa-vault","vol_path":"/volume1","hidden":true,"encryption":1,"enable_recycle_bin":false,"share_quota":102400,
                   "support_snapshot":true}],"total":2}
                """),
            "SYNO.Core.User" => Ok("""
                {"users":[{"name":"admin","description":"System default user","expired":"now","email":"zzzqa-mail@example.invalid"},
                  {"name":"zzzqa-itdoku","description":"ITDoku Kennwort ZZZQA-user-secret","expired":"normal"}],"total":2,"offset":0}
                """),
            "SYNO.Core.Group" => Ok("""
                {"groups":[{"name":"administrators","description":"System default admin group"},{"name":"zzzqa-team","description":"Team"}],"total":2}
                """),
            "SYNO.Core.Package" => Ok("""
                {"packages":[{"id":"HyperBackup","name":"Hyper Backup","version":"4.1.0-3718"},{"id":"SynologyPhotos","name":"Synology Photos","version":"1.7.0"}],"total":2}
                """),
            "SYNO.DSM.Network" => Ok("""
                {"hostname":"zzzqa-nas","dns":["192.0.2.53","192.0.2.54"],"gateway":"192.0.2.1","workgroup":"ZZZQA",
                 "interfaces":[{"id":"eth0","type":"lan","ip":[{"address":"192.0.2.70","netmask":"255.255.255.0"}],"ipv6":["2001:db8::70"],"mac":"00:11:32:00:00:01"}],
                 "pppoe":{"username":"zzzqa","password":"ZZZQA-ppp-secret"}}
                """),
            "SYNO.Backup.Task" => Ok("""
                {"task_list":[{"task_id":1,"name":"zzzqa-cloud pw: ZZZQA-task-secret","data_type":"data","target_type":"cloud_image","state":"backupable",
                   "repo":{"password":"ZZZQA-backup-secret"}}],"total":1}
                """),
            "SYNO.Core.FileServ.SMB" => Ok("""{"enable_samba":true,"workgroup":"ZZZQA"}"""),
            "SYNO.Core.FileServ.NFS" => Ok("""{"enable_nfs":false}"""),
            "SYNO.Core.Terminal" => Ok("""{"enable_ssh":true,"ssh_port":22,"enable_telnet":false}"""),
            "SYNO.Core.Security.Firewall" => Ok("""{"enable_firewall":true,"profile_name":"zzzqa-profile password=ZZZQA-fw-secret"}"""),
            "SYNO.Core.OTP.EnforcePolicy" => Ok("""{"otp_enforce_option":"admin"}"""),
            "SYNO.Core.Security.AutoBlock" => Ok("""{"enable":true,"attempts":10,"within_mins":5,"expire_day":0}"""),
            "SYNO.Core.SecurityScan.Status" => Ok("""{"sysStatus":"risk","lastScanTime":"1700000000"}"""),
            _ => Error(102),
        };
    }

    /// <summary>
    /// APIs as with DSM 7.2. SMB only in version 3 (checks the limiting of the preferred version), plus an API at a different
    /// path (ITDoku must not use it) and an API ITDoku never asks.
    /// </summary>
    internal const string Info = """
        {"SYNO.API.Auth":{"maxVersion":7,"minVersion":1,"path":"entry.cgi"},
         "SYNO.API.Info":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.DSM.Info":{"maxVersion":2,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.System":{"maxVersion":3,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Storage.CGI.Storage":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.Share":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.Share.KeyManager.AutoKey":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.User":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.Group":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.Package":{"maxVersion":2,"minVersion":1,"path":"entry.cgi"},
         "SYNO.DSM.Network":{"maxVersion":2,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Backup.Task":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.FileServ.SMB":{"maxVersion":3,"minVersion":3,"path":"entry.cgi"},
         "SYNO.Core.FileServ.NFS":{"maxVersion":2,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.Terminal":{"maxVersion":3,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.Security.Firewall":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.OTP.EnforcePolicy":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.Security.AutoBlock":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.Core.SecurityScan.Status":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
         "SYNO.FileStation.List":{"maxVersion":2,"minVersion":1,"path":"FileStation/file_share.cgi"}}
        """;
}
