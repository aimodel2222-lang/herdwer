import ctypes
import json
import platform
import re
import struct
import subprocess
import time
from ctypes import (POINTER, Structure, byref, c_char, c_char_p, c_int32,
                    c_size_t, c_uint16, c_uint32, c_void_p)

import psutil

KERNEL_INDEX_SMC = 2
SMC_CMD_READ_BYTES = 5
SMC_CMD_READ_INDEX = 8
SMC_CMD_READ_KEYINFO = 9

THRESHOLDS = {
    "cpu_temp_warn": 85.0,
    "cpu_temp_danger": 95.0,
    "gpu_temp_warn": 82.0,
    "gpu_temp_danger": 92.0,
    "battery_temp_warn": 40.0,
    "battery_temp_danger": 46.0,
    "cpu_usage_warn": 90.0,
    "cpu_usage_danger": 98.0,
    "ram_warn": 90.0,
    "ram_danger": 97.0,
    "disk_warn": 90.0,
    "disk_danger": 96.0,
    "battery_warn": 20.0,
    "battery_danger": 10.0,
    "speed_limit_warn": 99.0,
}

SENSOR_LABELS = {
    "TC0P": "قرب المعالج",
    "TC0D": "قلب المعالج",
    "TC0E": "نواة المعالج 1",
    "TC0F": "نواة المعالج 2",
    "TCGC": "الرسوميات المدمجة",
    "TCSA": "منطقة المعالج",
    "TCXC": "قلب المعالج (حزمة)",
    "TCXM": "المعالج (أقصى)",
    "TCXP": "المعالج (طاقة)",
    "TC0H": "مشتت المعالج",
    "TC0C": "نواة المعالج",
    "TC1C": "نواة المعالج 3",
    "TC2C": "نواة المعالج 4",
    "TC3C": "نواة المعالج 5",
    "TC4C": "نواة المعالج 6",
    "TC5C": "نواة المعالج 7",
    "TC6C": "نواة المعالج 8",
    "TC7C": "نواة المعالج 9",
    "TG0P": "قرب كرت الرسوميات",
    "TG0D": "قلب كرت الرسوميات",
    "TG0E": "نواة الرسوميات",
    "TG0F": "نواة الرسوميات",
    "TB0T": "البطارية",
    "TB1T": "البطارية 2",
    "TB2T": "البطارية 3",
    "TA0V": "حرارة المحيط",
    "TH0P": "مشتت الحرارة",
    "TH0H": "مشتت الحرارة",
    "TH0A": "مشتت الحرارة A",
    "TH0B": "مشتت الحرارة B",
    "TH0C": "مشتت الحرارة C",
    "TH0V": "مشتت الحرارة",
    "Th1H": "مشتت الحرارة 1",
    "Th2H": "مشتت الحرارة 2",
    "TS0P": "قاعدة اليد",
    "TS0S": "قاعدة اليد السفلية",
    "Ts0P": "قاعدة اليد اليسرى",
    "Ts0S": "قاعدة اليد السفلية",
    "Ts1P": "قاعدة اليد اليمنى",
    "Ts1S": "قاعدة اليد السفلية",
    "Ta0P": "حرارة المحيط",
    "TaSP": "حرارة المحيط",
    "TM0P": "الذاكرة",
    "TM0S": "الذاكرة",
    "TP0P": "لوحة التغذية",
    "TPCD": "منفذ الشاحن",
    "TW0P": "الواي فاي",
    "TN0P": "الجسر الشمالي",
    "TN0D": "الجسر الشمالي",
}

SMC_TEMP_EXCLUDE = {"TA0P"}
TEMP_KEY_PREFIXES = ("TC", "TG", "TB", "TH", "Ta", "Ts", "TP", "TM", "TW", "TN")


class Vers(Structure):
    _fields_ = [("major", c_char), ("minor", c_char), ("build", c_char),
                ("reserved", c_char), ("release", c_uint16)]


class PLimit(Structure):
    _fields_ = [("version", c_uint16), ("length", c_uint16),
                ("cpuPLimit", c_uint32), ("gpuPLimit", c_uint32),
                ("memPLimit", c_uint32)]


class KeyInfo(Structure):
    _fields_ = [("dataSize", c_uint32), ("dataType", c_uint32),
                ("dataAttributes", c_char)]


class SMCKeyData(Structure):
    _fields_ = [("key", c_uint32), ("vers", Vers), ("pLimitData", PLimit),
                ("keyInfo", KeyInfo), ("result", c_char), ("status", c_char),
                ("data8", c_char), ("data32", c_uint32),
                ("bytes", ctypes.c_ubyte * 32)]


IOKit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
System = ctypes.CDLL("/usr/lib/libSystem.B.dylib")

IOKit.IOServiceMatching.argtypes = [c_char_p]
IOKit.IOServiceMatching.restype = c_void_p
IOKit.IOServiceGetMatchingServices.argtypes = [c_uint32, c_void_p, POINTER(c_uint32)]
IOKit.IOServiceGetMatchingServices.restype = c_int32
IOKit.IOIteratorNext.argtypes = [c_uint32]
IOKit.IOIteratorNext.restype = c_uint32
IOKit.IOObjectRelease.argtypes = [c_uint32]
IOKit.IOObjectRelease.restype = c_int32
IOKit.IOServiceOpen.argtypes = [c_uint32, c_uint32, c_uint32, POINTER(c_uint32)]
IOKit.IOServiceOpen.restype = c_int32
IOKit.IOServiceClose.argtypes = [c_uint32]
IOKit.IOServiceClose.restype = c_int32
IOKit.IOConnectCallStructMethod.argtypes = [c_uint32, c_uint32, c_void_p, c_size_t,
                                            c_void_p, POINTER(c_size_t)]
IOKit.IOConnectCallStructMethod.restype = c_int32
System.mach_task_self.restype = c_uint32


def _fourcc(value):
    return value.to_bytes(4, "big").decode("latin-1", errors="replace")


def _key_value(key):
    return int.from_bytes(key.encode("latin-1"), "big")


def _run(cmd, timeout=4):
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=timeout)
        return proc.stdout.decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def _sysctl(name):
    return _run(["sysctl", "-n", name])


def _decode_value(data_type, data):
    if not data:
        return None
    dtype = data_type.strip("\x00 ")
    try:
        if dtype == "sp78" and len(data) >= 2:
            return int.from_bytes(data[:2], "big", signed=True) / 256.0
        if dtype == "fpe2" and len(data) >= 2:
            return int.from_bytes(data[:2], "big") / 4.0
        if dtype in ("ui8",) and len(data) >= 1:
            return float(data[0])
        if dtype in ("ui16", "si16") and len(data) >= 2:
            return float(int.from_bytes(data[:2], "big", signed=(dtype == "si16")))
        if dtype in ("ui32", "si32") and len(data) >= 4:
            return float(int.from_bytes(data[:4], "big", signed=(dtype == "si32")))
        if dtype == "flt" and len(data) >= 4:
            return struct.unpack(">f", data[:4])[0]
    except Exception:
        return None
    return None


class SMC:
    def __init__(self):
        self.conn = None
        self.open()

    def open(self):
        self.close()
        iterator = c_uint32()
        matching = IOKit.IOServiceMatching(b"AppleSMC")
        if not matching:
            raise RuntimeError("AppleSMC service not found")
        kr = IOKit.IOServiceGetMatchingServices(0, matching, byref(iterator))
        if kr != 0:
            raise RuntimeError("IOServiceGetMatchingServices failed")
        try:
            while True:
                device = IOKit.IOIteratorNext(iterator)
                if not device:
                    break
                conn = c_uint32()
                opened = IOKit.IOServiceOpen(device, System.mach_task_self(), 0, byref(conn))
                IOKit.IOObjectRelease(device)
                if opened == 0:
                    self.conn = conn.value
                    return
        finally:
            IOKit.IOObjectRelease(iterator)
        raise RuntimeError("Unable to open AppleSMC connection")

    def close(self):
        if self.conn:
            IOKit.IOServiceClose(self.conn)
            self.conn = None

    def _call(self, payload):
        if self.conn is None:
            self.open()
        output = SMCKeyData()
        output_size = c_size_t(ctypes.sizeof(SMCKeyData))
        kr = IOKit.IOConnectCallStructMethod(self.conn, KERNEL_INDEX_SMC,
                                             byref(payload), ctypes.sizeof(SMCKeyData),
                                             byref(output), byref(output_size))
        if kr != 0:
            self.close()
            return None
        return output

    def read(self, key):
        if len(key) != 4:
            return None
        first = SMCKeyData()
        first.key = _key_value(key)
        first.data8 = bytes([SMC_CMD_READ_KEYINFO])
        info = self._call(first)
        if info is None:
            return None
        size = int(info.keyInfo.dataSize)
        if size <= 0 or size > 32:
            return None
        dtype = _fourcc(info.keyInfo.dataType)
        second = SMCKeyData()
        second.key = first.key
        second.data8 = bytes([SMC_CMD_READ_BYTES])
        second.keyInfo.dataSize = size
        result = self._call(second)
        if result is None:
            return None
        return dtype, bytes(result.bytes[:size])

    def read_number(self, key):
        raw = self.read(key)
        if raw is None:
            return None
        value = _decode_value(raw[0], raw[1])
        return value

    def read_text(self, key):
        raw = self.read(key)
        if raw is None:
            return None
        return raw[1].decode("latin-1", errors="ignore").strip("\x00 ")

    def key_at(self, index):
        payload = SMCKeyData()
        payload.data8 = bytes([SMC_CMD_READ_INDEX])
        payload.data32 = index
        result = self._call(payload)
        if result is None:
            return None
        return _fourcc(result.key)

    def enumerate_temperature_keys(self):
        count_raw = self.read_number("#KEY")
        if count_raw is None:
            return []
        keys = []
        for index in range(min(int(count_raw), 1024)):
            key = self.key_at(index)
            if not key or len(key) != 4:
                continue
            raw = self.read(key)
            if raw is None:
                continue
            if raw[0].strip("\x00 ") == "sp78" and raw[1]:
                value = _decode_value(raw[0], raw[1])
                if value is not None and 0.5 < value < 130.0 and key not in SMC_TEMP_EXCLUDE:
                    keys.append(key)
        return keys

    def fans(self):
        fans = []
        count = self.read_number("FNum")
        total = int(count) if count is not None else 0
        total = min(total, 8)
        for index in range(total):
            rpm = self.read_number("F%dAc" % index)
            if rpm is None:
                continue
            minimum = self.read_number("F%dMn" % index) or 0.0
            maximum = self.read_number("F%dMx" % index) or 0.0
            ident = self.read("F%dID" % index)
            name = ""
            if ident is not None and len(ident[1]) > 4:
                name = ident[1][4:].decode("latin-1", errors="ignore").strip("\x00 ")
            if not name:
                name = "مروحة %d" % (index + 1)
            if "left" in name.lower():
                name = "المروحة اليسرى"
            elif "right" in name.lower():
                name = "المروحة اليمنى"
            span = max(maximum - minimum, 1.0)
            percent = max(0.0, min(100.0, (rpm - minimum) / span * 100.0))
            fans.append({
                "name": name,
                "rpm": round(rpm, 0),
                "min_rpm": round(minimum, 0),
                "max_rpm": round(maximum, 0),
                "percent": round(percent, 0),
            })
        fans.reverse()
        return fans


def _ioreg_battery():
    info = {"charging": None, "cycles": None, "health_percent": None}
    raw = _run(["ioreg", "-r", "-c", "AppleSmartBattery", "-w0"], timeout=5)
    if not raw:
        return info
    charging = re.search(r'"IsCharging"\s*=\s*(Yes|No)', raw)
    if charging:
        info["charging"] = charging.group(1) == "Yes"
    cycles = re.search(r'"CycleCount"\s*=\s*(\d+)', raw)
    if cycles:
        info["cycles"] = int(cycles.group(1))
    max_cap = re.search(r'"AppleRawMaxCapacity"\s*=\s*(\d+)', raw)
    design = re.search(r'"DesignCapacity"\s*=\s*(\d+)', raw)
    if max_cap and design:
        try:
            capacity = int(max_cap.group(1))
            design_capacity = int(design.group(1))
            if design_capacity > 0:
                info["health_percent"] = round(min(capacity / design_capacity * 100.0, 100.0), 0)
        except Exception:
            pass
    return info


def _thermal_speed_limit():
    raw = _run(["pmset", "-g", "therm"], timeout=4)
    match = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", raw)
    if match:
        return int(match.group(1))
    return None


def _format_seconds(seconds):
    if seconds is None:
        return None
    seconds = int(max(0, seconds))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return "%d يوم %02d:%02d:%02d" % (days, hours, minutes, secs)
    return "%02d:%02d:%02d" % (hours, minutes, secs)


class Monitor:
    def __init__(self):
        self.smc = None
        self.smc_keys = []
        try:
            self.smc = SMC()
            self.smc_keys = self.smc.enumerate_temperature_keys()
        except Exception:
            self.smc = None
            self.smc_keys = []
        self.smc_keys = [k for k in self.smc_keys if k in SENSOR_LABELS or k.startswith(TEMP_KEY_PREFIXES)]
        if not self.smc_keys:
            self.smc_keys = ["TC0P", "TC0D", "TC0E", "TC0F", "TG0P", "TB0T", "TA0V", "TH0P", "TS0P"]
        priority = {"TC0P": 0, "TC0D": 1, "TC0E": 2, "TC0F": 3, "TC0H": 4, "TG0P": 5,
                    "TB0T": 6, "TA0V": 7, "TH0P": 8, "TS0P": 9}
        self.smc_keys = sorted(self.smc_keys, key=lambda k: (priority.get(k, 50), k))
        self.static = self._static_info()
        self.prev_net = None
        self.prev_disk = None
        self.prev_time = None
        self.prev_cpu_high = 0
        self.speed_limit = 100
        self.last_thermal_check = 0.0
        self.battery_extra = _ioreg_battery()
        self.last_battery_check = 0.0
        psutil.cpu_percent(interval=None, percpu=True)
        psutil.cpu_percent(interval=None)
        self.sample()

    def _static_info(self):
        model = _sysctl("hw.model") or "Mac"
        cpu_model = _sysctl("machdep.cpu.brand_string") or platform.processor()
        base_mhz = None
        freq_raw = _sysctl("hw.cpufrequency")
        if freq_raw:
            try:
                base_mhz = int(round(int(freq_raw) / 1000000.0))
            except Exception:
                base_mhz = None
        physical = psutil.cpu_count(logical=False)
        logical = psutil.cpu_count(logical=True)
        return {
            "model": model,
            "cpu_model": cpu_model,
            "os": "macOS %s" % platform.mac_ver()[0],
            "base_mhz": base_mhz,
            "physical_cores": physical,
            "logical_cores": logical,
            "hostname": platform.node(),
        }

    def _read_temperatures(self):
        temperatures = []
        if self.smc is None:
            return temperatures
        for key in self.smc_keys:
            try:
                value = self.smc.read_number(key)
            except Exception:
                try:
                    self.smc.open()
                except Exception:
                    self.smc = None
                    break
                value = None
            if value is None or not (0.5 < value < 130.0):
                continue
            temperatures.append({
                "key": key,
                "label": SENSOR_LABELS.get(key, "حساس %s" % key),
                "value": round(value, 1),
            })
        return temperatures

    def _pick(self, temperatures):
        by_key = {item["key"]: item["value"] for item in temperatures}
        core_keys = [k for k in by_key if re.match(r"TC[0-9]C$", k)]
        core_keys += [k for k in ("TC0D", "TC0E", "TC0F", "TCXC", "TCXM", "TCXP") if k in by_key]
        cpu_values = [by_key[k] for k in core_keys if k in by_key]
        cpu = max(cpu_values) if cpu_values else by_key.get("TC0P")
        gpu_values = [v for k, v in by_key.items() if k.startswith("TG")]
        gpu = max(gpu_values) if gpu_values else None
        battery = by_key.get("TB0T")
        ambient = by_key.get("TA0V")
        heatsink = by_key.get("TH0P") or by_key.get("TH0H")
        return cpu, gpu, battery, ambient, heatsink

    def _rates(self, now):
        net = psutil.net_io_counters()
        disk = psutil.disk_io_counters()
        rates = {"net_down": None, "net_up": None, "disk_read": None, "disk_write": None}
        if self.prev_net is not None and self.prev_time is not None:
            elapsed = max(now - self.prev_time, 0.2)
            rates["net_down"] = max(0.0, (net.bytes_recv - self.prev_net.bytes_recv) / elapsed / 1048576.0)
            rates["net_up"] = max(0.0, (net.bytes_sent - self.prev_net.bytes_sent) / elapsed / 1048576.0)
        if self.prev_disk is not None and self.prev_time is not None and disk is not None:
            elapsed = max(now - self.prev_time, 0.2)
            rates["disk_read"] = max(0.0, (disk.read_bytes - self.prev_disk.read_bytes) / elapsed / 1048576.0)
            rates["disk_write"] = max(0.0, (disk.write_bytes - self.prev_disk.write_bytes) / elapsed / 1048576.0)
        self.prev_net = net
        self.prev_disk = disk
        self.prev_time = now
        rates["net_total_down"] = net.bytes_recv / 1073741824.0
        rates["net_total_up"] = net.bytes_sent / 1073741824.0
        return rates

    def _battery(self):
        now = time.time()
        if now - self.last_battery_check > 8.0:
            self.battery_extra = _ioreg_battery()
            self.last_battery_check = now
        try:
            battery = psutil.sensors_battery()
        except Exception:
            battery = None
        if battery is None:
            return None
        remaining = None
        if battery.secsleft not in (psutil.POWER_TIME_UNLIMITED, psutil.POWER_TIME_UNKNOWN):
            remaining = int(battery.secsleft)
        charging = self.battery_extra.get("charging")
        if charging is None:
            charging = bool(battery.power_plugged and battery.percent < 100)
        return {
            "percent": round(battery.percent, 0),
            "plugged": bool(battery.power_plugged),
            "charging": bool(charging),
            "remaining": remaining,
            "remaining_text": _format_seconds(remaining),
            "cycles": self.battery_extra.get("cycles"),
            "health_percent": self.battery_extra.get("health_percent"),
        }

    def _alerts(self, snapshot):
        alerts = []
        thresholds = THRESHOLDS

        def add(level, title, detail):
            alerts.append({"level": level, "title": title, "detail": detail})

        cpu_temp = snapshot["cpu"]["temp"]
        if cpu_temp is not None:
            if cpu_temp >= thresholds["cpu_temp_danger"]:
                add("danger", "حرارة المعالج في منطقة الخطر",
                    "وصلت حرارة المعالج إلى %.1f°م. احفظ عملك وأغلق التطبيقات الثقيلة فوراً." % cpu_temp)
            elif cpu_temp >= thresholds["cpu_temp_warn"]:
                add("warning", "ارتفاع في حرارة المعالج",
                    "حرارة المعالج %.1f°م. خفّف الحمل وتأكد من تهوية الجهاز." % cpu_temp)

        gpu_temp = snapshot["gpu_temp"]
        if gpu_temp is not None:
            if gpu_temp >= thresholds["gpu_temp_danger"]:
                add("danger", "حرارة كرت الرسوميات في منطقة الخطر",
                    "حرارة كرت الرسوميات %.1f°م. أوقف المهام الرسومية الثقيلة فوراً." % gpu_temp)
            elif gpu_temp >= thresholds["gpu_temp_warn"]:
                add("warning", "ارتفاع في حرارة كرت الرسوميات",
                    "حرارة كرت الرسوميات %.1f°م. خفّف المهام الرسومية." % gpu_temp)

        usage = snapshot["cpu"]["usage"]
        if usage >= thresholds["cpu_usage_warn"]:
            self.prev_cpu_high += 1
        else:
            self.prev_cpu_high = 0
        if self.prev_cpu_high >= 3:
            if usage >= thresholds["cpu_usage_danger"] and self.prev_cpu_high >= 5:
                add("danger", "حِمل المعالج قصوى",
                    "استهلاك المعالج %.0f%% لفترة طويلة. أغلق البرامج التي تستهلك المعالج." % usage)
            else:
                add("warning", "حِمل مرتفع على المعالج",
                    "استهلاك المعالج %.0f%%. راقب الأنشطة الثقيلة." % usage)

        mem = snapshot["mem"]
        if mem["percent"] >= thresholds["ram_danger"]:
            add("danger", "الذاكرة ممتلئة تقريباً",
                "استخدام الذاكرة %.0f%%. أغلق التطبيقات غير الضرورية فوراً." % mem["percent"])
        elif mem["percent"] >= thresholds["ram_warn"]:
            add("warning", "ضغط مرتفع على الذاكرة",
                "استخدام الذاكرة %.0f%%." % mem["percent"])

        disk = snapshot["disk"]
        if disk["percent"] >= thresholds["disk_danger"]:
            add("danger", "مساحة القرص حرجة",
                "القرص ممتلئ بنسبة %.0f%%. احذف الملفات غير الضرورية." % disk["percent"])
        elif disk["percent"] >= thresholds["disk_warn"]:
            add("warning", "مساحة القرص منخفضة",
                "القرص ممتلئ بنسبة %.0f%%." % disk["percent"])

        battery = snapshot["battery"]
        if battery is not None:
            if not battery["plugged"]:
                if battery["percent"] <= thresholds["battery_danger"]:
                    add("danger", "البطارية على وشك النفاد",
                        "نسبة البطارية %.0f%%. وصّل الشاحن الآن." % battery["percent"])
                elif battery["percent"] <= thresholds["battery_warn"]:
                    add("warning", "البطارية منخفضة",
                        "نسبة البطارية %.0f%%. وصّل الشاحن." % battery["percent"])
            elif not battery["charging"] and battery["percent"] <= 20:
                add("warning", "البطارية منخفضة ولا تشحن",
                    "الشاحن متصل لكن البطارية %.0f%% ولا تشحن. تحقق من الشاحن أو حالة البطارية." % battery["percent"])
            battery_temp = snapshot["battery_temp"]
            if battery_temp is not None:
                if battery_temp >= thresholds["battery_temp_danger"]:
                    add("danger", "حرارة البطارية مرتفعة جداً",
                        "حرارة البطارية %.1f°م. افصل الشاحن وأوقف الاستخدام الثقيل." % battery_temp)
                elif battery_temp >= thresholds["battery_temp_warn"]:
                    add("warning", "حرارة البطارية ترتفع",
                        "حرارة البطارية %.1f°م. راقبها عن قرب." % battery_temp)

        if self.speed_limit is not None and self.speed_limit < thresholds["speed_limit_warn"]:
            add("warning", "الجهاز يخفّض أداء المعالج",
                "سرعة المعالج مقيّدة بنسبة %d%% بسبب الحرارة أو استهلاك الطاقة." % self.speed_limit)

        return alerts

    def sample(self):
        now = time.time()
        if now - self.last_thermal_check > 10.0:
            limit = _thermal_speed_limit()
            if limit is not None:
                self.speed_limit = limit
            self.last_thermal_check = now

        per_core = psutil.cpu_percent(interval=None, percpu=True)
        usage = sum(per_core) / len(per_core) if per_core else 0.0
        temperatures = self._read_temperatures()
        cpu_temp, gpu_temp, battery_temp, ambient, heatsink = self._pick(temperatures)

        mem = psutil.virtual_memory()
        swap = psutil.swap_memory()
        disk = psutil.disk_usage("/")
        rates = self._rates(now)
        fans = self.smc.fans() if self.smc is not None else []
        battery = self._battery()
        load = psutil.getloadavg()
        uptime = now - psutil.boot_time()

        snapshot = {
            "time": time.strftime("%H:%M:%S"),
            "uptime": _format_seconds(uptime),
            "cpu": {
                "temp": round(cpu_temp, 1) if cpu_temp is not None else None,
                "usage": round(usage, 1),
                "cores": [round(v, 1) for v in per_core],
                "base_mhz": self.static["base_mhz"],
                "model": self.static["cpu_model"],
                "physical_cores": self.static["physical_cores"],
                "logical_cores": self.static["logical_cores"],
                "speed_limit": self.speed_limit,
            },
            "gpu_temp": round(gpu_temp, 1) if gpu_temp is not None else None,
            "battery_temp": round(battery_temp, 1) if battery_temp is not None else None,
            "ambient_temp": round(ambient, 1) if ambient is not None else None,
            "heatsink_temp": round(heatsink, 1) if heatsink is not None else None,
            "temperatures": temperatures,
            "mem": {
                "percent": round(mem.percent, 1),
                "used_gb": round((mem.total - mem.available) / 1073741824.0, 1),
                "total_gb": round(mem.total / 1073741824.0, 1),
                "available_gb": round(mem.available / 1073741824.0, 1),
                "swap_percent": round(swap.percent, 1),
                "swap_used_gb": round(swap.used / 1073741824.0, 1),
            },
            "disk": {
                "percent": round(disk.percent, 1),
                "used_gb": round(disk.used / 1073741824.0, 1),
                "total_gb": round(disk.total / 1073741824.0, 1),
                "free_gb": round(disk.free / 1073741824.0, 1),
                "read_mbps": round(rates["disk_read"], 1) if rates["disk_read"] is not None else None,
                "write_mbps": round(rates["disk_write"], 1) if rates["disk_write"] is not None else None,
            },
            "net": {
                "down_mbps": round(rates["net_down"], 2) if rates["net_down"] is not None else None,
                "up_mbps": round(rates["net_up"], 2) if rates["net_up"] is not None else None,
                "total_down_gb": round(rates["net_total_down"], 2),
                "total_up_gb": round(rates["net_total_up"], 2),
            },
            "battery": battery,
            "fans": fans,
            "system": {
                "model": self.static["model"],
                "os": self.static["os"],
                "hostname": self.static["hostname"],
                "load": [round(v, 2) for v in load],
                "processes": len(psutil.pids()),
            },
            "thresholds": THRESHOLDS,
        }
        alerts = self._alerts(snapshot)
        snapshot["alerts"] = alerts
        if any(a["level"] == "danger" for a in alerts):
            snapshot["overall"] = "danger"
        elif alerts:
            snapshot["overall"] = "warning"
        else:
            snapshot["overall"] = "safe"
        self.last_snapshot = snapshot
        return snapshot


if __name__ == "__main__":
    monitor = Monitor()
    print(json.dumps(monitor.sample(), ensure_ascii=False, indent=2))
