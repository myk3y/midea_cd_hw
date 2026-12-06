I wanted an Home Assistant integration to manage my Midea 300L Heat-Pump Hot Water cylinder, but the only ones I could find were from their AC division. I came across an integration that worked in Gladys, so I installed that and it was fabulous - https://github.com/guim31/gladys-midea

But I really didn't want to put years of Home Assistant in the bin and the other HA integrations just dont work properly, so with my able assistant, Baldrick Gemini of Google, I set about making his case work in HA



### `manifest.json`

Declares the Home Assistant custom integration metadata and Python dependencies.

* **Domain & version:** Registers `midea_cd_wh` (Version `0.1.0`) under `/config/custom_components/midea_cd_wh/`.
* **Dependencies:** Requires `pycryptodome` in `"requirements"` so `Crypto.Cipher.AES`, `Crypto.Util.Padding`, `Crypto.Util.strxor`, and `Crypto.Random` are available inside the Home Assistant runtime.

### `transport.py`

Implements Midea V3 (`0x8370`) session establishment, V2 (`5a5a`) inner packet framing/encryption, `0xAA` appliance frame extraction/construction, and the async TCP client (`MideaLanClient`).

* **Constants & helpers:** Defines `0x8370` message types (`0x0` handshake request, `0x1` handshake response, `0x3` encrypted response, `0x6` encrypted request), V2 constants (`V2_HEADER_LEN = 40`, `V2_TRAILER_LEN = 16`, `V2_SALT`, `V2_FIXED_AES_KEY`, `ZERO_IV`), `checksum`, `encode_v2_packet`, `extract_aa_frames`, and `build_c3_frame` (`0xAA` frame builder for `0xCD` water heaters).
* **`V3SecurityCodec`:**
* `build_handshake_request` / `process_handshake_response`: Encodes the device token into an `0x8370` handshake frame, decrypts the 32-byte block with `AES-128-CBC` (`ZERO_IV`) using the device `key`, verifies the trailing SHA-256 signature, and derives the 32-byte `_tcp_key` via `strxor`.
* `encode_8370` / `decode_8370` / `feed_and_decode`: Wraps and unwraps `0x8370` frames with a 2-byte sequence counter, padding, `AES-128-CBC` encryption/decryption using `_tcp_key`, and SHA-256 signing/verification over `header + body`.
* `build_v2_command_packet`: Constructs a 40-byte `5a5a0111` header with `_packet_time()` at bytes `12:20` and little-endian `device_id` at `20:28`, appends `AES-128-ECB` (`V2_FIXED_AES_KEY`, PKCS7-padded) command bytes, sets the little-endian length at `4:6`, and appends the 16-byte `encode32_data` MD5 digest (`md5(packet + V2_SALT)`).
* `decode_v2_inner_payloads` / `aes_decrypt`: Walks `5a5a` frames, slices `buf[pos + 40 : pos + total - 16]`, and decrypts inner payloads with `AES-128-ECB` (`V2_FIXED_AES_KEY`) before `extract_aa_frames` pulls out `0xAA` frames.


* **`MideaLanClient`:** Manages the asyncio TCP connection, handshake, `send_payload`, `request` (with predicate matching and queued waiters), background `_read_loop`, and clean `close`.

### `protocol.py`

Handles `0xCD` heat pump water heater (`APPLIANCE_WATER_HEATER = 0xCD`) state parsing, temperature format detection/conversion, mode selection, and set-command body construction.

* **Mode & model tables:** Defines `LEGACY_MODES`, `EXTENDED_MODES`, `NEW_PROTOCOL_MODELS`, `FORCED_TEMPERATURE_MODELS`, `EXTENDED_SUPPORT_INDICES`, `CAPABILITY_FLAGS_INDEX` (`66`), `NEW_BODY_LENGTH` (`35`), and `TR_MIN` / `TR_MAX` / `TR_DEFAULT` (`2`..`6`, default `5`).
* **`parse_cd_state(body)`:** Validates `len(body) >= 30`, decodes power/mode/smart/extended flags, vacation/Fahrenheit flags (when `len(body) > 35`), raw temperature bytes (`target`, `current`, `top`, `bottom`, `condenser`, `outdoor`, `compressor`, `max`, `min`), `error_code`, heater/pump/compressor status bits, and capability/support flags using `sup = lambda idx: None if at(idx) is None else (at(idx) == 0x01)`.
* **`cd_format(model, state)` & `merge_format(previous, next_fmt)`:** Determines whether temperature values use `"old"` (`(val - 30) / 2`) or `"new"` encoding and merges format state across updates (`RSJRAC02` uses `"old"` encoding).
* **`to_celsius(state, fmt)`:** Converts raw temperature values to °C using `_from_fahrenheit` or `_from_old` (`(val - 30.0) / 2.0` on unsigned byte values).
* **`selectable_modes(state)` & `build_set_cd_body(...)`:** Lists available operation modes for the device and builds the 25-byte `CD_GENERAL_BODY` (`0x01`) + sub-command `0x01` control payload.

### `coordinator.py` & `midea-devices.json`

* **`coordinator.py`:** Extracts the `0xCD` body (`frame[10:-1]`), calls `parse_cd_state`, resolves temperature scaling via `cd_format` / `merge_format` / `to_celsius`, and updates the 6 Home Assistant entities (`water_heater` and `sensor` entities such as Top Temperature and Outdoor Temperature).
* **`midea-devices.json`:** Stores local device credentials (`token`, `key`, `device_id`, IP/port, and model metadata such as `RSJRAC02`) used during V3 handshake/session testing.

Here is the reference mapping for `0xCD` body byte offsets (`body = frame[10:-1]`) and temperature conversions used in `protocol.py` and `coordinator.py`.

| Body Offset (`body[i]`) | Field / Role in `protocol.py` | Notes & Scaling |
| --- | --- | --- |
| `body[2]` | `power` (`bit 0x01`) and legacy mode bits (`0x02`, `0x04`, `0x08`) | Power on/off flag and base operation mode bits |
| `body[3]` | `raw["target"]` | Target setpoint; scaled via `(val - 30) / 2` in `"old"` mode (`RSJRAC02`) |
| `body[4]` | `raw["current"]` | Current water temperature; scaled via `(val - 30) / 2` in `"old"` mode |
| `body[5]` | `raw["top"]` | Top tank temperature; e.g., `0x92` (`146`) -> `(146 - 30) / 2 = 58.0 °C` |
| `body[6]` | `raw["bottom"]` | Bottom tank temperature; scaled via `(val - 30) / 2` in `"old"` mode |
| `body[7]` | `raw["condenser"]` | Condenser temperature byte |
| `body[8]` | `raw["outdoor"]` | Outdoor temperature; e.g., `0x5f` (`95`) -> `(95 - 30) / 2 = 32.5 °C` in `"old"` mode |
| `body[9]` | `raw["compressor"]` | Compressor temperature/status byte |
| `body[10]` | `raw["max"]` | Maximum allowed setpoint byte |
| `body[11]` | `raw["min"]` | Minimum allowed setpoint byte |
| `body[20]` | `error_code` | Active fault/error code byte |
| `body[27]` | Actuator bitmask (`bottom_heater`, `top_heater`, `water_pump`, `compressor_on`) | Bits `0x01`, `0x02`, `0x04`, `0x08` |
| `body[28]` | `electric_heater_support` (`0x01`) and `smart_flag` (`0x20`) | Mode/capability flags |
| `body[29]` | Secondary mode indicator (`0x04` -> smart mode fallback) | Used when `body[2]` mode bits are `0` |
| `body[35]` (when `len(body) > 35`) | `vacation` (`0x01`) and `fahrenheit` (`0x80`) | Only read on frames longer than `NEW_BODY_LENGTH` (`35`) |
| `body[52]`..`body[66]` | Extended capability/support flags (`53..55`, `57..60`, `66`) | `CAPABILITY_FLAGS_INDEX = 66` (`0x01` boost, `0x02` silent, `0x08` electric) |

### Temperature Conversion Formulas

* **Old encoding (`"old"`, used by `RSJRAC02`):** $T_{\text{°C}} = \frac{\text{raw} - 30.0}{2.0}$ (unsigned byte `0..255`).
* **Fahrenheit flag conversion (`_from_fahrenheit`):** $T_{\text{°C}} = \frac{\text{round}\left((\text{val} - 32.0) \times 5.0 \times \frac{10.0}{9.0}\right)}{10.0}$.
* **Set-command target encoding (`build_set_cd_body`):** $\text{raw}_{\text{target}} = \text{round}(T_{\text{target, °C}} \times 2.0 + 30.0)$ when `encoding == "old"`, otherwise `round(target_c)`.
