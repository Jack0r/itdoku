using ItDoku.Collectors;
using ItDoku.Transports;
using ItDoku.Transports.Ssh;

namespace ItDoku.Tests;

/// <summary>Das mitgelieferte Linux-Skript: nur lesende Befehle (Prüfer mit Gegenproben) und feste Prüfsumme.</summary>
public sealed class LinuxScriptTests
{
    private static RemoteScript Script => RemoteScript.Load(CollectorsAssembly.Assembly, "Linux.sh");

    [Fact]
    public void Embedded_linux_script_is_read_only()
    {
        var problems = ShellScriptSafety.Analyze(Script.Text);
        Assert.True(problems.Count == 0, string.Join("; ", problems));
    }

    [Fact]
    public void Script_has_lf_line_endings_and_the_pinned_hash()
    {
        Assert.DoesNotContain("\r", Script.Text, StringComparison.Ordinal);
        Assert.Equal(Collectors.Linux.LinuxCollector.ScriptSha256, Script.ShellSha256);
    }

    [Fact]
    public void Typical_read_lines_pass()
    {
        const string ok = """
            SUDO=
            if [ "$1" = sudo ]; then SUDO="sudo -n"; fi
            sec() { printf '\n@@itdoku %s\n' "$1"; }
            have() { command -v "$1" >/dev/null 2>&1; }
            printf 'x=%s\n' "$(systemctl is-active "ufw" 2>/dev/null)"
            if have ip; then ip -o addr show 2>/dev/null | head -n 10; fi
            for d in /etc/cron.daily /etc/cron.weekly; do ls -1 "$d" 2>/dev/null; done
            awk -F: '{ print $1 ":" $7 }' /etc/passwd   # Kommentar mit rm -rf und > Datei
            $SUDO dnf -C -q check-update
            PRIV=1
            export LC_ALL PATH
            $SUDO cat /sys/class/dmi/id/product_serial
            ss -Htuln
            hostname -f
            """;
        Assert.Empty(ShellScriptSafety.Analyze(ok));
    }

    [Theory]
    [InlineData("rm -rf /tmp/x")]
    [InlineData("cat /etc/passwd > /tmp/x")]
    [InlineData("cat /etc/passwd >> /tmp/x")]
    [InlineData("printf x 1>/tmp/x")]
    [InlineData("cat /etc/hosts | tee /tmp/x")]
    [InlineData("printf '%s' \"$(touch /tmp/x)\"")]
    [InlineData("printf '%s' `touch /tmp/x`")]
    [InlineData("x=$(curl http://example.invalid)")]
    [InlineData("sleep 100 &")]
    [InlineData("eval \"$x\"")]
    [InlineData(". /tmp/x")]
    [InlineData("sh -c 'rm x'")]
    [InlineData("$CMD /etc/passwd")]
    [InlineData("SUDO=sudo")]
    [InlineData("SUDO=\"sudo -u root\"")]
    [InlineData("LD_PRELOAD=/tmp/x.so cat /etc/hosts")]
    [InlineData("systemctl restart sshd")]
    [InlineData("systemctl stop ufw")]
    [InlineData("apt update")]
    [InlineData("apt-get upgrade")]
    [InlineData("dnf check-update")] // ohne -C lädt dnf Metadaten
    [InlineData("dnf -C install x")]
    [InlineData("ip link set eth0 down")]
    [InlineData("ip route add default via 10.0.0.1")]
    [InlineData("docker rm x")]
    [InlineData("docker run alpine")]
    [InlineData("ufw disable")]
    [InlineData("firewall-cmd --reload")]
    [InlineData("timedatectl set-ntp false")]
    [InlineData("awk '{ system(\"id\") }' /etc/passwd")]
    [InlineData("awk '{ print > \"/tmp/x\" }' /etc/passwd")]
    [InlineData("hostname neuername")]
    [InlineData("cat < /etc/shadow")]
    [InlineData("cat /etc/passwd <<EOF")]
    [InlineData("printf '%s' \"unclosed")]
    [InlineData("sudo -n cat /etc/shadow")] // sudo nur über das feste $SUDO
    // Lücken aus dem Review: feste Zuweisungen, export, Schleifenvariablen, Optionen, die schreiben oder weiter verbinden
    [InlineData("export SUDO=sudo")]
    [InlineData("export LD_PRELOAD")]
    [InlineData("for SUDO in rm; do $SUDO cat /etc/os-release; done")]
    [InlineData("PATH=/tmp:/usr/bin")]
    [InlineData("FOO=bar")]
    [InlineData("IFS=x")]
    [InlineData("awk -i inplace '{ print }' /etc/passwd")]
    [InlineData("awk -f /tmp/x.awk /etc/passwd")]
    [InlineData("ss -K dst 192.0.2.1")]
    [InlineData("ss -Htuln -D /tmp/x")]
    [InlineData("hostname --file=/tmp/x")]
    [InlineData("hostname -F/tmp/x")]
    [InlineData("ip -b - link show")]
    [InlineData("systemctl -H zzzqa list-units")]
    [InlineData("systemctl --host=zzzqa list-units")]
    [InlineData("timedatectl show -H zzzqa")]
    [InlineData("apt list -o Dir=/tmp")]
    [InlineData("cat /etc/shadow")]
    [InlineData("$SUDO cat /etc/shadow")]
    [InlineData("$SUDO grep x /etc/shadow")] // grep ist frei, aber nicht mit sudo
    [InlineData("$SUDO lvs")] // lvs nur mit den festen Argumenten
    public void Writing_or_unknown_commands_are_found(string line) => Assert.NotEmpty(ShellScriptSafety.Analyze(line));
}
