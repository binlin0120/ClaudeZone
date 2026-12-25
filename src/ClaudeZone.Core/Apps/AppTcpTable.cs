using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;

namespace ClaudeZone.Core.Apps;

internal readonly record struct AppSocket(int Pid, int LocalPort, int PeerPort, bool LocalPair, bool NonLoopback);

internal static class AppTcpTable
{
    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable([Out] byte[]? table, ref int size,
        bool sort, int family, int tableClass, int reserved);

    // TCP_TABLE_OWNER_PID_CONNECTIONS. Keep only the selected applications and gateway;
    // never return destination addresses, command lines or payloads.
    internal static List<AppSocket> Read(HashSet<int> owners)
    {
        List<AppSocket> result = [];
        if (owners.Count == 0) return result;
        foreach (var ipv6 in new[] { false, true })
        {
            int size = 0;
            byte[]? buffer = null;
            for (int attempt = 0; ; attempt++)
            {
                var error = GetExtendedTcpTable(buffer, ref size, false, ipv6 ? 23 : 2, 4, 0);
                if (error == 0 && buffer != null) break;
                if (error != 122 || attempt >= 4 || size is < 4 or > 32*1024*1024)
                    throw new Win32Exception((int)error);
                buffer = new byte[size];
            }
            int count = BinaryPrimitives.ReadInt32LittleEndian(buffer);
            int stride = ipv6 ? 56 : 24;
            if (count < 0 || count > (buffer.Length - 4) / stride) throw new InvalidDataException();
            for (int i = 0; i < count; i++)
            {
                var row = buffer.AsSpan(4 + i * stride, stride);
                int pid = BinaryPrimitives.ReadInt32LittleEndian(row[^4..]);
                if (!owners.Contains(pid) || BinaryPrimitives.ReadInt32LittleEndian(row[(ipv6 ? 48 : 0)..]) != 5) continue;
                var peer = new IPAddress(ipv6 ? row[24..40] : row[12..16]);
                bool pair = !ipv6 && peer.Equals(IPAddress.Loopback) && row[4..8].SequenceEqual(IPAddress.Loopback.GetAddressBytes());
                result.Add(new(pid, BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 20 : 8)..]),
                    BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 44 : 16)..]), pair, !IPAddress.IsLoopback(peer)));
            }
        }
        return result;
    }
}
