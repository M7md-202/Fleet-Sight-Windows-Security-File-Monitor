# Find first TCP port in [start..end] that can bind on 0.0.0.0 (same as uvicorn --host 0.0.0.0).
param(
    [int]$Start = 8000,
    [int]$End = 8010
)
for ($p = $Start; $p -le $End; $p++) {
    try {
        $s = [System.Net.Sockets.Socket]::new(
            [System.Net.Sockets.AddressFamily]::InterNetwork,
            [System.Net.Sockets.SocketType]::Stream,
            [System.Net.Sockets.ProtocolType]::Tcp)
        $s.Bind([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, $p))
        $s.Close()
        Write-Output $p
        exit 0
    }
    catch { }
}
exit 1
