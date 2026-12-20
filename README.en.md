[Русский](README.md) · **English**

# ESP32-Zapret-Router

Firmware for the **ESP32-C3 Super Mini** that connects to your home Wi-Fi and creates a separate network for a Smart TV. Select the network on your TV. No additional apps, VPN or certificates are required.

**[Download firmware](https://github.com/qventymr/esp32-zapret-router/releases/latest)** · [ESP-IDF v5.5.2](https://github.com/espressif/esp-idf/tree/v5.5.2) · [Issues](https://github.com/qventymr/esp32-zapret-router/issues)

## Network layout

Home router → 2.4 GHz Wi-Fi → ESP32-C3 → **YouTube_Free** → TV

- A single radio runs in station and WPA2 access point modes on the same channel, with up to three clients.
- IPv4, DHCP, 192 NAPT entries and DNS forwarding to the home router. The board retries Wi-Fi association five seconds after a disconnect.
- The local dashboard shows connection status, throughput, free memory and TLS counters. Settings persist in NVS. No external telemetry.

## Flash the prebuilt firmware

Use an ESP32-C3 Super Mini with 4 MB flash, a USB data cable and Python 3.12. Download the **esp32c3** ZIP from [Releases](https://github.com/qventymr/esp32-zapret-router/releases/latest), extract it and open a terminal in the folder containing the three .bin files. Replace PORT with the board port, such as COM3 or /dev/ttyACM0.

```sh
python -m pip install "esptool==4.14.0" pyserial
python -m serial.tools.list_ports
python -m esptool --port PORT flash_id
python -m esptool --port PORT get_security_info
```

Continue only for an ESP32-C3 with 4 MB flash and both Secure Boot and Flash Encryption disabled. If connection fails, hold BOOT, tap RST, release BOOT and check the port again.

> **Warning.** Flashing replaces the bootloader, partition table and application. Existing data may become inaccessible. Back up to a private location outside the repository. Flash dumps may contain passwords. Use a fresh filename for each backup.

```sh
python -m esptool --chip esp32c3 --port PORT read_flash 0 0x400000 ../backup.bin
python -m esptool --chip esp32c3 --port PORT verify_flash 0 ../backup.bin
```

Once the backup verifies, compare the image hashes with SHA256SUMS.txt, then write all three images. Stop if any command fails.

```sh
python -m esptool --chip esp32c3 --port PORT write_flash --flash_mode dio --flash_freq 80m --flash_size 4MB 0x0 bootloader.bin 0x8000 partition-table.bin 0x10000 esp32-zapret-router.bin
python -m serial.tools.miniterm PORT 115200
```

Tap RST with BOOT released. Reopen the terminal on the new port if it changes. Exit miniterm with Ctrl+]. To update an installation with the same partition layout, write only the app at 0x10000. Erasing all flash removes settings.

## First connection

1. Find `First setup` in the USB console. The board generates its own credentials. Use the value after `WPA2=` for Wi-Fi and after `admin=` for the dashboard. The line appears at every boot until the home SSID is set. Store both passwords securely.
2. Join **YouTube_Free** on your phone. Stay connected when warned about missing internet. Disable cellular data during testing.
3. Visit [http://192.168.4.1](http://192.168.4.1). The dashboard is in Russian. Enter the dashboard password and tap **Показать состояние** (Show status).
4. Enter your home 2.4 GHz WPA2 network name and password in **SSID** and **Пароль Wi-Fi**. The home subnet must not overlap 192.168.4.0/24. Blank fields retain existing values.
5. Start with mode 0 and tap **Сохранить и перезапустить** (Save and restart). Rejoin YouTube_Free, check **STA DHCP OK** and open an ordinary website.
6. For YouTube, select **mode 3** and leave **Блокировать UDP/443** (Block UDP/443) unchecked. Save, connect the TV to YouTube_Free and play a video.

The local dashboard uses HTTP and NVS storage is unencrypted. Configure on a trusted network and restrict physical USB access. Passwords take 8–63 bytes and the SSID up to 32 bytes. The dashboard password accepts ASCII letters, digits, hyphens and underscores.

## TCP modes

| Mode | ClientHello processing |
|---|---|
| 0 | Ordinary routing |
| 1 | Split after the first byte of the visible SNI hostname |
| 2 | Split halfway through the hostname |
| 3 | Reverse segment order and adaptive handling for GoogleVideo |

The lwIP hook checks forwarded IPv4 TCP/443 traffic before NAPT. For [selected domains](main/packet.c) it changes TCP segmentation while preserving the original byte stream. HTTPS stays encrypted. Mode 3 compares three segmentation strategies and an unchanged control for GoogleVideo. Once a client acknowledges 64 KiB, the corresponding strategy gets priority for up to two minutes.

ECH and incomplete SNI extensions can prevent matching. QUIC is not parsed. A separate checkbox drops eligible UDP/443 packets **for all sites**. TCP fallback depends on the client.

## Troubleshooting

- Check that the phone stayed on YouTube_Free after reboot. If offline, check STA status, the assigned IP and DNS. The local DNS relay supports UDP/53.
- If the page loads but playback stalls, start at 360p and compare 480p on the same clip. Watch Video TLS and Video TCP in mode 3. These counters exclude QUIC.
- For an issue, include the board model, version, mode and sanitized counters. Remove credentials, SSIDs, MACs, IP addresses and file paths. Keep flash dumps and full serial logs private.

## Build and tests

Run from the repository root in an activated [ESP-IDF v5.5.2](https://docs.espressif.com/projects/esp-idf/en/v5.5.2/esp32c3/get-started/index.html) shell. CMake selects esp32c3.

```sh
idf.py build
idf.py size
```

After backing up, use `idf.py -p PORT flash monitor` to flash from source. Host tests use Python 3.12, GCC and Node.js. On Windows use MinGW-w64.

```sh
python -B tests/transit.py
node tests/panel.js
```

## Acknowledgments

- [Fairen8/esp32-zapret](https://github.com/Fairen8/esp32-zapret) — thank you for esp_desync. The SNI parser comes from desync_tls.c. Split and disorder strategies were adapted for forwarded packets. [MIT](licenses/esp32-zapret.txt).
- [martin-ger/esp32_nat_router](https://github.com/martin-ger/esp32_nat_router) — thank you for the AP+STA, NAPT and network interface hook design reference. The implementation here was written independently.
- [Espressif ESP-IDF](https://github.com/espressif/esp-idf) and lwIP provide the build tools and networking stack. [Component notices](licenses/).
