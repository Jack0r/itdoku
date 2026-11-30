using CommunityToolkit.Mvvm.ComponentModel;
using ItDoku.Collectors.Engine;

namespace ItDoku.ViewModels;

/// <summary>Zeile der gespeicherten Zertifikate und Host-Schlüssel, mit Auswahl zum Vergessen.</summary>
public sealed partial class KnownPeerItem(KnownPeer peer) : ObservableObject
{
    public KnownPeer Peer { get; } = peer;

    [ObservableProperty] public partial bool IsSelected { get; set; }
}
