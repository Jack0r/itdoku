using CommunityToolkit.Mvvm.ComponentModel;
using ItDoku.Collectors.Engine;

namespace ItDoku.ViewModels;

/// <summary>Row of the stored certificates and host keys, with a selection for forgetting.</summary>
public sealed partial class KnownPeerItem(KnownPeer peer) : ObservableObject
{
    public KnownPeer Peer { get; } = peer;

    [ObservableProperty] public partial bool IsSelected { get; set; }
}
