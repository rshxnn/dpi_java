# DPI Engine — Java Port

Java 17 port of [perryvegehan/Packet_analyzer](https://github.com/perryvegehan/Packet_analyzer) (C++17).  
All original functionality is preserved: PCAP reading/writing, Ethernet/IP/TCP/UDP parsing,
TLS SNI extraction, HTTP Host extraction, flow tracking, blocking rules, and the
multi-threaded LB → FP pipeline.

---

## File structure

```
src/main/java/dpi/
├── AppType.java          ← enum class AppType  +  sniToAppType()       (types.h/cpp)
├── FiveTuple.java        ← struct FiveTuple                             (types.h)
├── Flow.java             ← per-connection state                         (main_working.cpp)
├── RawPacket.java        ← raw bytes from PCAP                          (pcap_reader.h)
├── ParsedPacket.java     ← parsed header fields                         (packet_parser.h)
├── PcapReader.java       ← PcapReader::open / readNextPacket            (pcap_reader.cpp)
├── PcapWriter.java       ← output PCAP file writer
├── PacketParser.java     ← PacketParser::parse (Ethernet/IP/TCP/UDP)    (packet_parser.cpp)
├── SniExtractor.java     ← SNIExtractor + HTTPHostExtractor             (sni_extractor.cpp)
├── RuleManager.java      ← RuleManager (IP / app / domain rules)        (rule_manager.h)
├── ThreadSafeQueue.java  ← TSQueue<T>                                   (thread_safe_queue.h)
├── ProcessingStats.java  ← thread-safe counters
├── WorkPacket.java       ← queue message: raw + parsed + tuple
├── FastPath.java         ← FastPath worker thread                       (fast_path.cpp)
├── LoadBalancer.java     ← LoadBalancer thread                          (load_balancer.cpp)
├── DpiEngine.java        ← single-threaded engine                       (main_working.cpp)
├── DpiEngineMt.java      ← multi-threaded engine                        (dpi_mt.cpp)
└── Main.java             ← CLI entry point
```

---

## Build

**Gradle (recommended):**
```bash
./gradlew jar          # produces build/libs/dpi-all.jar
```

**Maven:**
```bash
mvn package            # produces target/dpi-engine-2.0.0-shaded.jar
```

Requires **Java 17+**.

---

## Run

### Single-threaded (equivalent of `main_working.cpp`)
```bash
java -jar build/libs/dpi-all.jar input.pcap output.pcap
```

### Multi-threaded (equivalent of `dpi_mt.cpp`)
```bash
java -jar build/libs/dpi-all.jar input.pcap output.pcap --mt
java -jar build/libs/dpi-all.jar input.pcap output.pcap --mt --lbs 4 --fps 4
```

### With blocking rules
```bash
java -jar build/libs/dpi-all.jar test_dpi.pcap out.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip  192.168.1.50 \
    --block-domain facebook
```

### Full option list
```
<input.pcap>              Input capture file
<output.pcap>             Output (filtered) capture file
--mt                      Use multi-threaded engine
--lbs <N>                 Load Balancer thread count (default 2, requires --mt)
--fps <N>                 FastPath threads per LB   (default 2, requires --mt)
--block-app  <name>       Block by app  (YouTube, Facebook, TikTok, Netflix …)
--block-ip   <x.x.x.x>   Block by source IP
--block-domain <substr>   Block any SNI containing this substring
```

---

## C++ → Java translation notes

| C++ concept | Java equivalent |
|---|---|
| `uint8_t / uint16_t / uint32_t` | `byte/int/long` with `& 0xFF / 0xFFFF / 0xFFFFFFFFL` masks |
| `std::optional<T>` | `Optional<T>` |
| `std::unordered_map` | `HashMap` |
| `struct` (plain data) | Plain Java class with public fields |
| `enum class AppType` | `enum AppType` with methods |
| `ntohs() / ntohl()` | Manual big-endian reads (`readUint16BE`, `readUint32BE`) |
| `std::mutex + condition_variable` | `ReentrantLock + Condition` |
| Template `TSQueue<T>` | Generic `ThreadSafeQueue<T>` |
| `std::thread` | `java.lang.Thread` |
| `atomic<long>` counters | `LongAdder` |
| `fread` binary file I/O | `DataInputStream` wrapping `BufferedInputStream` |
| `fwrite` binary file I/O | `DataOutputStream` wrapping `BufferedOutputStream` |
| `std::string::find` (substring) | `String.contains` / `String.toLowerCase` |

### Key differences

- **No pointer arithmetic.** All byte-level work uses explicit offset indices into `byte[]` arrays, mirroring the C++ pointer arithmetic directly.
- **Signed bytes.** Java `byte` is signed (`-128..127`). Every byte read from the network is masked: `buf[i] & 0xFF` to get the unsigned value `0..255`.
- **Network byte order.** Java has no `ntohs`/`ntohl` but network protocols are big-endian, so two-byte fields are `(buf[i] & 0xFF) << 8 | (buf[i+1] & 0xFF)`.
- **No raw file I/O structs.** The C++ code casts raw `char*` pointers to header structs. In Java we parse fields field-by-field from a `byte[]` — safer and equally readable.
- **Thread model.** Java threads map 1-to-1 to OS threads just like `std::thread`. The `ThreadSafeQueue` uses the standard Java Monitor pattern (`ReentrantLock + Condition`) which is equivalent to `std::mutex + std::condition_variable`.
