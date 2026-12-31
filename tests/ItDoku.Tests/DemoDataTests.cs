using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using ItDoku.Core.Model;
using ItDoku.Report;
using Chapters = ItDoku.Report.DocumentBuilder.Chapters;

namespace ItDoku.Tests;

/// <summary>
/// The demo data must fill the document it is shown with in the README, and must contain nothing that could be taken for a real
/// environment.
/// </summary>
public sealed partial class DemoDataTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    [Fact]
    public void The_written_run_yields_the_complete_document()
    {
        var run = DemoData.Write(_dir);
        var edits = CustomerRedactions.Load(_dir, DemoData.Customer)!;
        var doc = DocumentBuilder.Build(DemoData.Customer, RunStore.ReadRaw(run), DemoData.At, RunStore.ReadTargets(run), redaction: new RedactionInput(edits, null));

        string[] expected =
        [
            Chapters.Introduction, Chapters.Contacts, Chapters.Windows, Chapters.ActiveDirectory, Chapters.Hardware, Chapters.Vsphere, Chapters.Firewall, Chapters.Wlan, Chapters.Veeam,
            Chapters.NetworkMap, Chapters.Snmp, Chapters.Ups, Chapters.Storage, Chapters.Findings, Chapters.Devices, Chapters.Protocol,
        ];
        Assert.Empty(expected.Except(doc.Sections.Select(s => s.Id)));
        Assert.DoesNotContain("could not be generated", HtmlRenderer.Render(doc));

        var files = ReportWriter.WriteWithCustomerRedaction(run, DemoData.Customer, DemoData.At, excel: true);
        Assert.Null(files.RedactionNote);
        Assert.All(new[] { files.Word, files.Html, files.DrawIo, files.Excel }, f => Assert.True(File.Exists(f), f));
    }

    [Fact]
    public void The_map_connects_every_device_and_shows_each_kind_of_line()
    {
        var graph = NetworkMap.Build(DemoData.Outputs());
        Assert.Empty(graph.Ambiguous);
        Assert.All(graph.Nodes, n => Assert.True(graph.Links.Any(l => l.A == n.Id || l.B == n.Id), $"{n.Label} has no connection"));
        Assert.Equal("sw-core-01", Assert.Single(graph.Nodes, n => n.StpRoot).Label);
        Assert.Single(graph.Links, l => l.Blocked);
        Assert.Contains(graph.Links, l => l.Derived);
        Assert.Contains(graph.Links, l => l.BothSides);
        // Host and management board are one device: found by the serial number.
        Assert.Equal(2, graph.Nodes.Count(n => n.Kind == MapNodeKind.Hypervisor));
        Assert.Single(graph.Nodes, n => n.Kind == MapNodeKind.Server);

        var routers = LogicalMap.Build(DemoData.Outputs()).Graph.Nodes.Where(n => n.Kind == MapNodeKind.Network).Select(n => n.Label);
        Assert.Equal(["fw-01", "sw-core-01"], routers.Order(StringComparer.Ordinal));
    }

    /// <summary>The lines in draw.io must end where they end in the document: at the edge of their own two boxes.</summary>
    [Fact]
    public void Drawio_lines_end_where_they_end_in_the_document()
    {
        var doc = DocumentBuilder.Build(DemoData.Customer, DemoData.Outputs(), DemoData.At, DemoData.Targets());
        var drawings = doc.Figures();
        var pages = XDocument.Parse(DrawIoWriter.Write(drawings)).Descendants("diagram").ToList();
        Assert.Equal(2, pages.Count);
        var swapped = 0;
        for (var p = 0; p < pages.Count; p++)
        {
            var boxes = pages[p].Descendants("UserObject").Where(e => e.Element("mxCell")!.Attribute("vertex") is not null)
                .ToDictionary(e => e.Attribute("id")!.Value, e => e.Descendants("mxGeometry").Single());
            var edges = pages[p].Descendants("mxCell").Where(e => e.Attribute("edge") is not null).ToList();
            Assert.Equal(drawings[p].Lines.Count, edges.Count);
            foreach (var (edge, line) in edges.Zip(drawings[p].Lines))
            {
                var style = edge.Attribute("style")!.Value.Split(';', StringSplitOptions.RemoveEmptyEntries).Select(s => s.Split('=')).ToDictionary(s => s[0], s => s[1]);
                (double X, double Y) Point(string end, string box)
                {
                    double Share(string axis) => double.Parse(style[end + axis], CultureInfo.InvariantCulture);
                    double Size(string name) => double.Parse(boxes[edge.Attribute(box)!.Value].Attribute(name)!.Value, CultureInfo.InvariantCulture);
                    Assert.InRange(Share("X"), 0, 1);
                    Assert.InRange(Share("Y"), 0, 1);
                    return (Size("x") + Share("X") * Size("width"), Size("y") + Share("Y") * Size("height"));
                }
                var (source, target) = (Point("exit", "source"), Point("entry", "target"));
                if (Math.Abs(source.X - line.X1) > 0.2 || Math.Abs(source.Y - line.Y1) > 0.2) { (source, target) = (target, source); swapped++; }
                Assert.Equal(line.X1, source.X, 0.2);
                Assert.Equal(line.Y1, source.Y, 0.2);
                Assert.Equal(line.X2, target.X, 0.2);
                Assert.Equal(line.Y2, target.Y, 0.2);
            }
        }
        // Positive control: lines whose first point is not at the first device occur, and lines within one row.
        Assert.True(swapped > 0);
        Assert.Contains(drawings.SelectMany(d => d.Lines), l => l.Y1 == l.Y2);
    }

    [Fact]
    public void Only_documentation_addresses()
    {
        var run = DemoData.Write(_dir);
        var text = string.Concat(Directory.EnumerateFiles(_dir, "*.json", SearchOption.AllDirectories).Select(File.ReadAllText));
        Assert.StartsWith(_dir, run);
        Assert.Empty(Foreign(text));
        // Counter-check: the patterns see addresses at all, and foreign ones are reported.
        Assert.True(Ipv4().Count(text) > 100);
        Assert.True(Mac().Count(text) > 100);
        Assert.Equal(["192.168.1.10", "00:11:22:33:44:55", "someone@company.test"], Foreign("192.168.1.10. 192.0.2.1 12.3.2.3617 00:11:22:33:44:55 02:00:5E:00:00:01 someone@company.test it@example.com"));
    }

    private static IEnumerable<string> Foreign(string text) =>
        Ipv4().Matches(text).Select(m => m.Value).Where(a => !Documentation().IsMatch(a) && !a.StartsWith("255.", StringComparison.Ordinal) && a is not ("0.0.0.0" or DemoData.BmcFirmware))
            .Concat(Mac().Matches(text).Select(m => m.Value).Where(m => !m.StartsWith("02:", StringComparison.Ordinal)))
            .Concat(Mail().Matches(text).Select(m => m.Value).Where(m => !m.EndsWith("@example.com", StringComparison.Ordinal) && !m.EndsWith("@example.net", StringComparison.Ordinal)));

    // Not part of a longer version number such as 12.3.2.3617, 16.0.4185.3 or 142.0.3595.65.
    [GeneratedRegex(@"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")]
    private static partial Regex Ipv4();

    [GeneratedRegex(@"^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$")]
    private static partial Regex Documentation();

    [GeneratedRegex(@"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")]
    private static partial Regex Mac();

    [GeneratedRegex(@"[\w.]+@[\w.]+\w")]
    private static partial Regex Mail();

    /// <summary>
    /// Writes the demo run for build/readme-shots.ps1. Target: environment variable ITDOKU_SAMPLE_DIR. Deliberately not cleaned
    /// up.
    /// </summary>
    [Fact(Explicit = true)]
    public void Write_demo_run()
    {
        var target = Environment.GetEnvironmentVariable("ITDOKU_SAMPLE_DIR") ?? throw new InvalidOperationException("ITDOKU_SAMPLE_DIR is missing");
        DemoData.Write(target);
    }
}
