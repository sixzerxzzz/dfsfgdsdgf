using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;
using System.Collections.ObjectModel;
using System.Net;
using System.Windows;

namespace AlbionNetworkMonitor;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<PacketRow> _rows = new();
    private LibPcapLiveDevice? _device;
    private long _total, _in, _out;

    public MainWindow()
    {
        InitializeComponent();
        PacketsGrid.ItemsSource = _rows;
        LoadDevices();
        Closed += (_, _) => StopCapture();
    }

    private void LoadDevices()
    {
        DeviceBox.Items.Clear();
        var devices = CaptureDeviceList.Instance;
        foreach (var dev in devices)
            DeviceBox.Items.Add(dev);
        if (DeviceBox.Items.Count > 0) DeviceBox.SelectedIndex = 0;
    }

    private void Refresh_Click(object sender, RoutedEventArgs e) => LoadDevices();

    private void Start_Click(object sender, RoutedEventArgs e)
    {
        if (DeviceBox.SelectedItem is not LibPcapLiveDevice selected)
        {
            MessageBox.Show("Выбери сетевой интерфейс.");
            return;
        }

        try
        {
            _device = selected;
            _device.OnPacketArrival += OnPacketArrival;
            _device.Open(DeviceModes.Promiscuous, 1000);
            _device.Filter = "ip";
            _device.StartCapture();

            StartButton.IsEnabled = false;
            StopButton.IsEnabled = true;
            StatsText.Text = "Захват запущен…";
        }
        catch (Exception ex)
        {
            StopCapture();
            MessageBox.Show("Не удалось начать захват. Запусти программу от имени администратора и проверь Npcap.\n\n" + ex.Message);
        }
    }

    private void Stop_Click(object sender, RoutedEventArgs e) => StopCapture();

    private void StopCapture()
    {
        try
        {
            if (_device is not null)
            {
                _device.OnPacketArrival -= OnPacketArrival;
                if (_device.Started) _device.StopCapture();
                _device.Close();
                _device = null;
            }
        }
        catch { }
        Dispatcher.Invoke(() =>
        {
            StartButton.IsEnabled = true;
            StopButton.IsEnabled = false;
        });
    }

    private void OnPacketArrival(object sender, PacketCapture e)
    {
        try
        {
            var raw = e.GetPacket();
            var packet = Packet.ParsePacket(raw.LinkLayerType, raw.Data);
            var ip = packet.Extract<IPPacket>();
            if (ip is null) return;

            string protocol = packet.Extract<TcpPacket>() is not null ? "TCP" :
                              packet.Extract<UdpPacket>() is not null ? "UDP" : "IP";
            string src = ip.SourceAddress.ToString();
            string dst = ip.DestinationAddress.ToString();

            // Direction is inferred relative to the selected interface's IPv4 addresses.
            string direction = IsLocalAddress(src) ? "Исходящий" :
                               IsLocalAddress(dst) ? "Входящий" : "Неизвестно";

            var row = new PacketRow(DateTime.Now.ToString("HH:mm:ss.fff"),
                direction, protocol, src, dst, raw.Data.Length.ToString());

            Dispatcher.BeginInvoke(() =>
            {
                _rows.Insert(0, row);
                if (_rows.Count > 500) _rows.RemoveAt(_rows.Count - 1);
                _total++;
                if (direction == "Входящий") _in++;
                if (direction == "Исходящий") _out++;
                StatsText.Text = $"Пакетов: {_total} | Входящих: {_in} | Исходящих: {_out}";
            });
        }
        catch { /* Ignore malformed or unsupported frames. */ }
    }

    private bool IsLocalAddress(string address)
    {
        try
        {
            var local = _device?.Addresses
                .Select(a => a.Addr?.ipAddress)
                .Where(a => a is not null)
                .Select(a => a!.ToString());
            return local?.Contains(address) == true;
        }
        catch { return false; }
    }
}

public record PacketRow(string Time, string Direction, string Protocol,
    string Source, string Destination, string Length);
