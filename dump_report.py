import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed

if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    YELLOW  = "\033[93m"
    GREEN   = "\033[92m"
    CYAN    = "\033[96m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"
    GREY    = "\033[90m"
    BG_RED  = "\033[41m"

_USE_COLOR = True

def col(color: str, text: str) -> str:
    return f"{color}{text}{C.RESET}" if _USE_COLOR else text

def _enable_win_ansi():
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleMode(
                ctypes.windll.kernel32.GetStdHandle(-11), 7
            )
        except Exception:
            pass


DEFAULT_SYM = r"srv*C:\Symbols*https://msdl.microsoft.com/download/symbols"

_POOL_CODES = {"0X19","0XC1","0XC2","0XC5","0XC6","0XD0","0XD1",
               "0XDE","0X4E","0XCC","0XCD"}

_WHEA_CODES = {"0X124","0X9C","0X122"}


BUGCHECK_NAMES = {
    0x01: "APC_INDEX_MISMATCH",
    0x03: "INVALID_AFFINITY_SET",
    0x04: "INVALID_DATA_ACCESS_TRAP",
    0x05: "INVALID_PROCESS_ATTACH_ATTEMPT",
    0x06: "INVALID_PROCESS_DETACH_ATTEMPT",
    0x07: "INVALID_SOFTWARE_INTERRUPT",
    0x08: "IRQL_NOT_DISPATCH_LEVEL",
    0x09: "IRQL_NOT_GREATER_OR_EQUAL",
    0x0A: "IRQL_NOT_LESS_OR_EQUAL",
    0x0B: "NO_EXCEPTION_HANDLING_SUPPORT",
    0x0C: "MAXIMUM_WAIT_OBJECTS_EXCEEDED",
    0x0D: "MUTEX_LEVEL_NUMBER_VIOLATION",
    0x0E: "NO_USER_MODE_CONTEXT",
    0x0F: "SPIN_LOCK_ALREADY_OWNED",
    0x10: "SPIN_LOCK_NOT_OWNED",
    0x11: "THREAD_NOT_MUTEX_OWNER",
    0x12: "TRAP_CAUSE_UNKNOWN",
    0x13: "EMPTY_THREAD_REAPER_LIST",
    0x14: "CREATE_DELETE_LOCK_NOT_LOCKED",
    0x15: "LAST_CHANCE_CALLED_AT_BAD_IRQL",
    0x16: "CID_HANDLE_CREATION",
    0x17: "CID_HANDLE_DELETION",
    0x18: "REFERENCE_BY_POINTER",
    0x19: "BAD_POOL_HEADER",
    0x1A: "MEMORY_MANAGEMENT",
    0x1B: "PFN_SHARE_COUNT",
    0x1C: "PFN_REFERENCE_COUNT",
    0x1D: "NO_SPIN_LOCK_AVAILABLE",
    0x1E: "KMODE_EXCEPTION_NOT_HANDLED",
    0x1F: "SHARED_RESOURCE_CONV_ERROR",
    0x20: "KERNEL_APC_PENDING_DURING_EXIT",
    0x21: "QUOTA_UNDERFLOW",
    0x22: "FILE_SYSTEM",
    0x23: "FAT_FILE_SYSTEM",
    0x24: "NTFS_FILE_SYSTEM",
    0x25: "NPFS_FILE_SYSTEM",
    0x26: "CDFS_FILE_SYSTEM",
    0x27: "RDR_FILE_SYSTEM",
    0x28: "CORRUPT_ACCESS_TOKEN",
    0x29: "SECURITY_SYSTEM",
    0x2A: "INCONSISTENT_IRP",
    0x2B: "PANIC_STACK_SWITCH",
    0x2C: "PORT_DRIVER_INTERNAL",
    0x2D: "SCSI_DISK_DRIVER_INTERNAL",
    0x2E: "DATA_BUS_ERROR",
    0x2F: "INSTRUCTION_BUS_ERROR",
    0x30: "SET_OF_INVALID_CONTEXT",
    0x31: "PHASE0_INITIALIZATION_FAILED",
    0x32: "PHASE1_INITIALIZATION_FAILED",
    0x34: "CACHE_MANAGER",
    0x35: "NO_MORE_IRP_STACK_LOCATIONS",
    0x36: "DEVICE_REFERENCE_COUNT_NOT_ZERO",
    0x37: "FLOPPY_INTERNAL_ERROR",
    0x38: "SERIAL_DRIVER_INTERNAL",
    0x39: "SYSTEM_EXIT_OWNED_MUTEX",
    0x3A: "SYSTEM_UNWIND_PREVIOUS_USER",
    0x3B: "SYSTEM_SERVICE_EXCEPTION",
    0x3C: "INTERRUPT_UNWIND_ATTEMPTED",
    0x3D: "INTERRUPT_EXCEPTION_NOT_HANDLED",
    0x3E: "MULTIPROCESSOR_CONFIGURATION_NOT_SUPPORTED",
    0x3F: "NO_MORE_SYSTEM_PTES",
    0x40: "TARGET_MDL_TOO_SMALL",
    0x41: "MUST_SUCCEED_POOL_EMPTY",
    0x42: "ATDISK_DRIVER_INTERNAL",
    0x43: "NO_SUCH_PARTITION",
    0x44: "MULTIPLE_IRP_COMPLETE_REQUESTS",
    0x45: "INSUFFICIENT_SYSTEM_MAP_REGS",
    0x46: "DEREF_UNKNOWN_LOGON_SESSION",
    0x47: "REF_UNKNOWN_LOGON_SESSION",
    0x48: "CANCEL_STATE_IN_COMPLETED_IRP",
    0x49: "PAGE_FAULT_WITH_INTERRUPTS_OFF",
    0x4A: "IRQL_GT_ZERO_AT_SYSTEM_SERVICE",
    0x4B: "STREAMS_INTERNAL_ERROR",
    0x4C: "FATAL_UNHANDLED_HARD_ERROR",
    0x4D: "NO_PAGES_AVAILABLE",
    0x4E: "PFN_LIST_CORRUPT",
    0x4F: "NDIS_INTERNAL_ERROR",
    0x50: "PAGE_FAULT_IN_NONPAGED_AREA",
    0x51: "REGISTRY_ERROR",
    0x52: "MAILSLOT_FILE_SYSTEM",
    0x53: "NO_BOOT_DEVICE",
    0x54: "LM_SERVER_INTERNAL_ERROR",
    0x55: "DATA_COHERENCY_EXCEPTION",
    0x56: "INSTRUCTION_COHERENCY_EXCEPTION",
    0x57: "XNS_INTERNAL_ERROR",
    0x58: "FTDISK_INTERNAL_ERROR",
    0x59: "PINBALL_FILE_SYSTEM",
    0x5A: "CRITICAL_SERVICE_FAILED",
    0x5B: "SET_ENV_VAR_FAILED",
    0x5C: "HAL_INITIALIZATION_FAILED",
    0x5D: "UNSUPPORTED_PROCESSOR",
    0x5E: "OBJECT_INITIALIZATION_FAILED",
    0x5F: "SECURITY_INITIALIZATION_FAILED",
    0x60: "PROCESS_INITIALIZATION_FAILED",
    0x61: "HAL1_INITIALIZATION_FAILED",
    0x62: "OBJECT1_INITIALIZATION_FAILED",
    0x63: "SECURITY1_INITIALIZATION_FAILED",
    0x64: "SYMBOLIC_INITIALIZATION_FAILED",
    0x65: "MEMORY1_INITIALIZATION_FAILED",
    0x66: "CACHE_INITIALIZATION_FAILED",
    0x67: "CONFIG_INITIALIZATION_FAILED",
    0x68: "FILE_INITIALIZATION_FAILED",
    0x69: "IO1_INITIALIZATION_FAILED",
    0x6A: "LPC_INITIALIZATION_FAILED",
    0x6B: "PROCESS1_INITIALIZATION_FAILED",
    0x6C: "REFMON_INITIALIZATION_FAILED",
    0x6D: "SESSION1_INITIALIZATION_FAILED",
    0x6E: "SESSION2_INITIALIZATION_FAILED",
    0x6F: "SESSION3_INITIALIZATION_FAILED",
    0x70: "SESSION4_INITIALIZATION_FAILED",
    0x71: "SESSION5_INITIALIZATION_FAILED",
    0x72: "ASSIGN_DRIVE_LETTERS_FAILED",
    0x73: "CONFIG_LIST_FAILED",
    0x74: "BAD_SYSTEM_CONFIG_INFO",
    0x75: "CANNOT_WRITE_CONFIGURATION",
    0x76: "PROCESS_HAS_LOCKED_PAGES",
    0x77: "KERNEL_STACK_INPAGE_ERROR",
    0x78: "PHASE0_EXCEPTION",
    0x79: "MISMATCHED_HAL",
    0x7A: "KERNEL_DATA_INPAGE_ERROR",
    0x7B: "INACCESSIBLE_BOOT_DEVICE",
    0x7C: "BUGCODE_NDIS_DRIVER",
    0x7D: "INSTALL_MORE_MEMORY",
    0x7E: "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
    0x7F: "UNEXPECTED_KERNEL_MODE_TRAP",
    0x80: "NMI_HARDWARE_FAILURE",
    0x81: "SPIN_LOCK_INIT_FAILURE",
    0x82: "DFS_FILE_SYSTEM",
    0x85: "SETUP_FAILURE",
    0x89: "MBR_CHECKSUM_MISMATCH",
    0x8B: "MBR_CHECKSUM_MISMATCH",
    0x8E: "KERNEL_MODE_EXCEPTION_NOT_HANDLED",
    0x8F: "PP0_INITIALIZATION_FAILED",
    0x90: "PP1_INITIALIZATION_FAILED",
    0x92: "UP_DRIVER_ON_MP_SYSTEM",
    0x93: "INVALID_KERNEL_HANDLE",
    0x94: "KERNEL_STACK_LOCKED_AT_EXIT",
    0x96: "INVALID_WORK_QUEUE_ITEM",
    0x97: "BOUND_IMAGE_UNSUPPORTED",
    0x98: "END_OF_NT_EVALUATION_PERIOD",
    0x99: "INVALID_REGION_OR_SEGMENT",
    0x9A: "SYSTEM_LICENSE_VIOLATION",
    0x9B: "UDFS_FILE_SYSTEM",
    0x9C: "MACHINE_CHECK_EXCEPTION",
    0x9E: "USER_MODE_HEALTH_MONITOR",
    0x9F: "DRIVER_POWER_STATE_FAILURE",
    0xA0: "INTERNAL_POWER_ERROR",
    0xA1: "PCI_BUS_DRIVER_INTERNAL",
    0xA2: "MEMORY_IMAGE_CORRUPT",
    0xA3: "ACPI_DRIVER_INTERNAL",
    0xA4: "CNSS_FILE_SYSTEM_FILTER",
    0xA5: "ACPI_BIOS_ERROR",
    0xA7: "BAD_EXHANDLE",
    0xAC: "HAL_MEMORY_ALLOCATION",
    0xB4: "VIDEO_DRIVER_INIT_FAILURE",
    0xC1: "SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION",
    0xC2: "BAD_POOL_CALLER",
    0xC4: "DRIVER_VERIFIER_DETECTED_VIOLATION",
    0xC5: "DRIVER_CORRUPTED_EXPOOL",
    0xC6: "DRIVER_CAUGHT_MODIFYING_FREED_POOL",
    0xC7: "TIMER_OR_DPC_INVALID",
    0xC8: "IRQL_UNEXPECTED_VALUE",
    0xC9: "DRIVER_VERIFIER_IOMANAGER_VIOLATION",
    0xCA: "PNP_DETECTED_FATAL_ERROR",
    0xCB: "DRIVER_LEFT_LOCKED_PAGES_IN_PROCESS",
    0xCC: "PAGE_FAULT_IN_FREED_SPECIAL_POOL",
    0xCD: "PAGE_FAULT_BEYOND_END_OF_ALLOCATION",
    0xCE: "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS",
    0xCF: "TERMINAL_SERVER_DRIVER_MADE_INCORRECT_MEMORY_REFERENCE",
    0xD0: "DRIVER_CORRUPTED_MMPOOL",
    0xD1: "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
    0xD2: "BUGCODE_ID_DRIVER",
    0xD3: "DRIVER_PORTION_MUST_BE_NONPAGED",
    0xD4: "SYSTEM_SCAN_AT_RAISED_IRQL_CAUGHT_IMPROPER_DRIVER_UNLOAD",
    0xD5: "DRIVER_PAGE_FAULTED_IN_STACK",
    0xD6: "DRIVER_CAUGHT_MODIFYING_FREED_POOL_2",
    0xD7: "DRIVER_UNMAPPING_INVALID_VIEW",
    0xD8: "DRIVER_USED_EXCESSIVE_PTES",
    0xD9: "LOCKED_PAGES_TRACKER_CORRUPTION",
    0xDA: "SYSTEM_PTE_MISUSE",
    0xDB: "DRIVER_CORRUPTED_SYSPTES",
    0xDC: "DRIVER_INVALID_STACK_ACCESS",
    0xDE: "POOL_CORRUPTION_IN_FILE_AREA",
    0xDF: "IMPERSONATING_WORKER_THREAD",
    0xE0: "ACPI_BIOS_FATAL_ERROR",
    0xE1: "WORKER_THREAD_RETURNED_AT_BAD_IRQL",
    0xE2: "MANUALLY_INITIATED_CRASH",
    0xE3: "RESOURCE_NOT_OWNED",
    0xE4: "WORKER_INVALID",
    0xE6: "DRIVER_VERIFIER_DMA_VIOLATION",
    0xE7: "INVALID_FLOATING_POINT_STATE",
    0xE8: "INVALID_CANCEL_OF_FILE_OPEN",
    0xE9: "ACTIVE_EX_WORKER_THREAD_TERMINATION",
    0xEA: "THREAD_STUCK_IN_DEVICE_DRIVER",
    0xEB: "DIRTY_MAPPED_PAGES_CONGESTION",
    0xEC: "SESSION_HAS_VALID_SPECIAL_POOL_ON_EXIT",
    0xED: "UNMOUNTABLE_BOOT_VOLUME",
    0xEF: "CRITICAL_PROCESS_DIED",
    0xF0: "STORAGE_MINIPORT_ERROR",
    0xF1: "SCSI_VERIFIER_DETECTED_VIOLATION",
    0xF2: "HARDWARE_INTERRUPT_STORM",
    0xF3: "DISORDERLY_SHUTDOWN",
    0xF4: "CRITICAL_OBJECT_TERMINATION",
    0xF5: "FLTMGR_FILE_SYSTEM",
    0xF6: "PCI_VERIFIER_DETECTED_VIOLATION",
    0xF7: "DRIVER_OVERRAN_STACK_BUFFER",
    0xF8: "RAMDISK_BOOT_INITIALIZATION_FAILED",
    0xF9: "DRIVER_RETURNED_STATUS_REPARSE_FOR_VOLUME_OPEN",
    0xFA: "HTTP_DRIVER_CORRUPTED",
    0xFC: "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
    0xFD: "DIRTY_NOWRITE_PAGES_CONGESTION",
    0xFE: "BUGCODE_USB_DRIVER",
    0xFF: "RESERVE_QUEUE_OVERFLOW",
    0x100: "LOADER_BLOCK_MISMATCH",
    0x101: "CLOCK_WATCHDOG_TIMEOUT",
    0x102: "DPC_WATCHDOG_TIMEOUT",
    0x103: "MUP_FILE_SYSTEM",
    0x104: "AGP_INVALID_ACCESS",
    0x105: "AGP_GART_CORRUPTION",
    0x106: "AGP_ILLEGALLY_REPROGRAMMED",
    0x108: "THIRD_PARTY_FILE_SYSTEM_FAILURE",
    0x109: "CRITICAL_STRUCTURE_CORRUPTION",
    0x10A: "APP_TAGGING_INITIALIZATION_FAILED",
    0x10C: "FSRTL_EXTRA_CREATE_PARAMETER_VIOLATION",
    0x10D: "WDF_VIOLATION",
    0x10E: "VIDEO_MEMORY_MANAGEMENT_INTERNAL",
    0x119: "VIDEO_SCHEDULER_INTERNAL_ERROR",
    0x11A: "EM_INITIALIZATION_FAILURE",
    0x11B: "DRIVER_RETURNED_HOLDING_CANCEL_LOCK",
    0x11C: "ATTEMPTED_WRITE_TO_CM_PROTECTED_STORAGE",
    0x11D: "EVENT_TRACING_FATAL_ERROR",
    0x11E: "TOO_MANY_RECURSIVE_FAULTS",
    0x11F: "INVALID_DRIVER_HANDLE",
    0x120: "BITLOCKER_FATAL_ERROR",
    0x121: "DRIVER_VIOLATION",
    0x122: "WHEA_INTERNAL_ERROR",
    0x123: "CRYPTO_SELF_TEST_FAILURE",
    0x124: "WHEA_UNCORRECTABLE_ERROR",
    0x125: "NMR_INVALID_STATE",
    0x126: "NETIO_INVALID_POOL_CALLER",
    0x127: "PAGE_NOT_ZERO",
    0x128: "WORKER_THREAD_RETURNED_WITH_BAD_IO_PRIORITY",
    0x129: "WORKER_THREAD_RETURNED_WITH_BAD_PAGING_IO_PRIORITY",
    0x12A: "MUI_NO_VALID_SYSTEM_LANGUAGE",
    0x12B: "FAULTY_HARDWARE_CORRUPTED_PAGE",
    0x12C: "EXFAT_FILE_SYSTEM",
    0x12D: "VOLSNAP_OVERLAPPED_TABLE_ACCESS",
    0x12E: "INVALID_MDL_RANGE",
    0x12F: "VHD_BOOT_INITIALIZATION_FAILED",
    0x130: "DYNAMIC_ADD_PROCESSOR_MISMATCH",
    0x131: "INVALID_EXTENDED_PROCESSOR_STATE",
    0x132: "RESOURCE_OWNER_POINTER_INVALID",
    0x133: "DPC_WATCHDOG_VIOLATION",
    0x134: "DRIVE_EXTENDER",
    0x135: "REGISTRY_FILTER_DRIVER_EXCEPTION",
    0x136: "VHD_BOOT_HOST_VOLUME_NOT_ENOUGH_SPACE",
    0x137: "WIN32K_HANDLE_MANAGER",
    0x138: "GPIO_CONTROLLER_DRIVER_ERROR",
    0x139: "KERNEL_SECURITY_CHECK_FAILURE",
    0x13A: "KERNEL_MODE_HEAP_CORRUPTION",
    0x13B: "PASSIVE_INTERRUPT_ERROR",
    0x13C: "INVALID_IO_BOOST_STATE",
    0x13D: "CRITICAL_INITIALIZATION_FAILURE",
    0x13E: "ERRATA_WORKAROUND_UNSUCCESSFUL",
    0x140: "STORAGE_DEVICE_ABNORMALITY_DETECTED",
    0x141: "VIDEO_ENGINE_TIMEOUT_DETECTED",
    0x142: "VIDEO_TDR_APPLICATION_BLOCKED",
    0x143: "PROCESSOR_DRIVER_INTERNAL",
    0x144: "BUGCODE_USB3_DRIVER",
    0x145: "ASYNC_THREAD_FAILURE",
    0x146: "KERNEL_WMI_INTERNAL",
    0x147: "ABNORMAL_RESET_DETECTED",
    0x14C: "FATAL_ABNORMAL_RESET_ERROR",
    0x14D: "EXCEPTION_SCOPE_INVALID",
    0x14E: "SOC_CRITICAL_DEVICE_REMOVED",
    0x14F: "PDC_WATCHDOG_TIMEOUT",
    0x150: "TCPIP_AOAC_NIC_ACTIVE_REFERENCE_LEAK",
    0x151: "UNSUPPORTED_INSTRUCTION_MODE",
    0x152: "INVALID_PUSH_LOCK_FLAGS",
    0x153: "KERNEL_LOCK_ENTRY_LEAKED_ON_THREAD_TERMINATION",
    0x154: "UNEXPECTED_STORE_EXCEPTION",
    0x155: "OS_DATA_TAMPERING",
    0x157: "KERNEL_THREAD_PRIORITY_FLOOR_VIOLATION",
    0x158: "ILLEGAL_IOMMU_PAGE_FAULT",
    0x159: "HAL_ILLEGAL_IOMMU_PAGE_FAULT",
    0x15A: "SDBUS_INTERNAL_ERROR",
    0x15B: "WORKER_THREAD_RETURNED_WITH_SYSTEM_PAGE_PRIORITY_ACTIVE",
    0x160: "WIN32K_ATOMIC_CHECK_FAILURE",
    0x161: "LIVE_SYSTEM_DUMP",
    0x162: "KERNEL_AUTO_BOOST_INVALID_LOCK_RELEASE",
    0x163: "WORKER_THREAD_TEST_CONDITION",
    0x164: "WIN32K_CRITICAL_FAILURE",
    0x165: "CLUSTER_CSV_STATUS_IO_TIMEOUT_LIVEDUMP",
    0x175: "PREVIOUS_FATAL_ABNORMAL_RESET_ERROR",
    0x178: "ELAM_DRIVER_DETECTED_FATAL_ERROR",
    0x187: "VIDEO_DWMINIT_TIMEOUT_FALLBACK_BDD",
    0x189: "BAD_OBJECT_HEADER",
    0x18A: "SILO_CORRUPT",
    0x18B: "SECURE_KERNEL_ERROR",
    0x18C: "HYPERGUARD_VIOLATION",
    0x18D: "SECURE_FAULT_UNHANDLED",
    0x18E: "KERNEL_PARTITION_REFERENCE_VIOLATION",
    0x191: "PF_DETECTED_CORRUPTION",
    0x192: "KERNEL_AUTO_BOOST_LOCK_ACQUISITION_WITH_RAISED_IRQL",
    0x196: "LOADER_ROLLBACK_DETECTED",
    0x197: "WIN32K_SECURITY_FAILURE",
    0x199: "KERNEL_STORAGE_SLOT_IN_USE",
    0x19A: "WORKER_THREAD_RETURNED_WHILE_ATTACHED_TO_SILO",
    0x19B: "TTM_FATAL_ERROR",
    0x19C: "WIN32K_POWER_WATCHDOG_TIMEOUT",
    0x19D: "CLUSTER_CSV_CLUSSVC_DISCONNECT_WATCHDOG",
    0x1A0: "TTM_WATCHDOG_TIMEOUT",
    0x1A1: "WIN32K_CALLOUT_WATCHDOG_BUGCHECK",
    0x1A2: "WIN32K_CALLOUT_WATCHDOG_LIVEDUMP",
    0x1AA: "EXCEPTION_ON_INVALID_STACK",
    0x1AB: "UNWIND_ON_INVALID_STACK",
}



def bugcheck_name(code: int) -> str:
    return BUGCHECK_NAMES.get(code, f"UNKNOWN_0x{code:X}")


def classify_va(addr_str: str) -> str:
    try:
        addr = int(addr_str.replace("`", "").replace("0x", ""), 16)
    except ValueError:
        return ""
    if addr < 0x0000_8000_0000_0000:
        return "User-mode address space"
    if 0xFFFF_F680_0000_0000 <= addr <= 0xFFFF_F6FF_FFFF_FFFF:
        return "PTE mapping space"
    if 0xFFFF_F700_0000_0000 <= addr <= 0xFFFF_F77F_FFFF_FFFF:
        return "Hyper space"
    if 0xFFFF_F780_0000_0000 <= addr <= 0xFFFF_F78F_FFFF_FFFF:
        return "Shared user data / HAL"
    if 0xFFFF_8000_0000_0000 <= addr <= 0xFFFF_DFFF_FFFF_FFFF:
        return "Direct mapped physical memory"
    if 0xFFFF_E000_0000_0000 <= addr <= 0xFFFF_E7FF_FFFF_FFFF:
        return "Non-paged pool"
    if 0xFFFF_E800_0000_0000 <= addr <= 0xFFFF_EFFF_FFFF_FFFF:
        return "Paged pool"
    if 0xFFFF_F000_0000_0000 <= addr <= 0xFFFF_F3FF_FFFF_FFFF:
        return "System cache"
    if 0xFFFF_F400_0000_0000 <= addr <= 0xFFFF_F5FF_FFFF_FFFF:
        return "System PTE region"
    if 0xFFFF_A000_0000_0000 <= addr <= 0xFFFF_BFFF_FFFF_FFFF:
        return "Non-paged pool expansion"
    return "Kernel address space"


def _first(pattern: str, text: str, flags: int = 0) -> str:
    m = re.search(pattern, text, flags)
    return m.group(1).strip() if m else ""


def severity_label(d: dict) -> str:
    bucket = (d.get("failure_bucket") or "").upper()
    code   = (d.get("bugcheck_hex")   or "").upper()
    mod    = (d.get("module_name")    or "").lower()
    if mod == "hardware" or "MEMORY_CORRUPTION" in bucket:
        return "CRITICAL-HW"
    if code in ("0X124", "0X9C", "0X2E", "0X7F"):
        return "CRITICAL-HW"
    if "0XEF" in code or "0XF4" in code or "CRITICAL" in bucket:
        return "CRITICAL"
    if mod in ("nt", "ntkrnlmp", "ntoskrnl"):
        return "HIGH-KERNEL"
    if "driver" in bucket.lower() or mod.endswith(".sys"):
        return "HIGH-DRIVER"
    return "MEDIUM"


def sev_color(label: str) -> str:
    if "CRITICAL" in label:
        return C.RED
    if "HIGH" in label:
        return C.YELLOW
    return C.GREEN



_MONTHS = {v: i for i, v in enumerate(
    ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], 1
)}

def parse_crash_time_utc(session_time_str: str):
    m = re.match(
        r"\w+ (\w+)\s+(\d+) (\d+):(\d+):(\d+)(?:\.\d+)? (\d{4})"
        r"\s+\(UTC\s*([+-])\s*(\d+):(\d+)\)",
        (session_time_str or "").strip(),
    )
    if not m:
        return None
    mon, day, hr, mi, sec, yr, sign, tzh, tzm = m.groups()
    month = _MONTHS.get(mon)
    if not month:
        return None
    local = datetime.datetime(int(yr), month, int(day), int(hr), int(mi), int(sec))
    offset = datetime.timedelta(hours=int(tzh), minutes=int(tzm))
    return local - offset if sign == "+" else local + offset



def find_cdb() -> str:
    candidates = ["cdbX64.exe"]
    localappdata = os.environ.get("LOCALAPPDATA", "")
    if localappdata:
        candidates.append(
            os.path.join(localappdata, "Microsoft", "WindowsApps", "cdbX64.exe")
        )
    candidates += [
        r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
        r"C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe",
    ]
    for c in candidates:
        try:
            subprocess.run([c, "/?"], capture_output=True, timeout=5)
            return c
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass
    sys.exit("ERROR: cdbX64.exe not found. Install WinDbg from the Microsoft Store.")


def _run(cdb: str, dump_path: str, sym: str, cmds: str, timeout: int) -> str:
    try:
        r = subprocess.run(
            [cdb, "-z", dump_path, "-y", sym, "-c", cmds],
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
        )
        return r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return f"[TIMEOUT] {os.path.basename(dump_path)} timed out after {timeout}s"
    except Exception as exc:
        return f"[ERROR] {exc}"


def run_cdb(cdb: str, dump_path: str, sym: str, timeout: int = 180) -> str:
    cmds = "!analyze -v; r; lm; lmf; .echo ===DONE===; q"
    return _run(cdb, dump_path, sym, cmds, timeout)


def run_cdb_deep(cdb: str, dump_path: str, sym: str,
                 bugcheck_hex: str, args: dict, dump_type: str,
                 timeout: int = 90) -> str:
    code = (bugcheck_hex or "").upper()
    cmds = []

    if code in _WHEA_CODES:
        cmds.append("!whea")

    if code in _POOL_CODES:
        addr = args.get("arg1") or args.get("arg2")
        if addr and addr != "0":
            cmds.append(f"!pool {addr}")

    if any(k in dump_type for k in ("Bitmap", "Complete", "Summary")):
        cmds.append("~*kb")

    if not cmds:
        return ""

    return _run(cdb, dump_path, sym, "; ".join(cmds) + "; q", timeout)



def parse_registers(raw: str) -> dict:
    regs = {}
    for reg in ("rax","rbx","rcx","rdx","rsi","rdi",
                "rip","rsp","rbp","r8","r9","r10","r11","r12","r13","r14","r15"):
        m = re.search(rf"\b{reg}=([0-9a-fA-F]+)", raw)
        if m:
            regs[reg] = m.group(1)
    for flag in ("efl", "cr3"):
        m = re.search(rf"\b{flag}=([0-9a-fA-F]+)", raw)
        if m:
            regs[flag] = m.group(1)
    return regs


def parse_modules(raw: str) -> list:
    modules = []
    for m in re.finditer(
        r"^([\da-fA-F`]{8,})\s+([\da-fA-F`]{8,})\s+(\w+)\s+((?:[A-Za-z]:\\|\\\\)[^\n]+)",
        raw, re.MULTILINE | re.IGNORECASE,
    ):
        start, end, name, path = m.groups()
        path = path.strip()
        try:
            size_kb = (
                int(end.replace("`", ""), 16) - int(start.replace("`", ""), 16)
            ) // 1024
        except ValueError:
            size_kb = 0

        is_ms = bool(re.search(
            r"\\(Windows|System32|SysWOW64|WinSxS|Microsoft\.NET)[\\]",
            path, re.IGNORECASE,
        )) or name.lower() in ("nt", "hal", "win32k", "ntdll", "ntoskrnl")

        flagged = (not is_ms) and bool(path)

        modules.append({
            "name":         name,
            "start":        start,
            "end":          end,
            "size_kb":      size_kb,
            "path":         path,
            "is_microsoft": is_ms,
            "flagged":      flagged,
        })
    return modules


def parse_symbol_health(raw: str) -> list:
    issues = []
    for m in re.finditer(
        r"(?:WARNING|ERROR)[^\n]*(?:symbol|pdb|sym|module)[^\n]*",
        raw, re.IGNORECASE,
    ):
        txt = m.group(0).strip()
        if txt not in issues:
            issues.append(txt)
    deferred = len(re.findall(r"\(deferred\)", raw))
    if deferred > 3:
        issues.append(f"{deferred} module(s) with deferred (unresolved) symbols")
    return issues


def parse_all_thread_stacks(deep_raw: str) -> list:
    threads = []
    blocks = re.split(r"^\s*\d+\s+Id:", deep_raw, flags=re.MULTILINE)
    for block in blocks[1:]:
        tid_m = re.match(r"\s*([\da-fA-F.]+)", block)
        tid = tid_m.group(1) if tid_m else "?"
        frames = []
        for line in block.splitlines():
            fm = re.match(
                r"\s*[\da-fA-F`]+\s+[\da-fA-F`]+\s+[\da-fA-F`]+\s+(.+)", line
            )
            if fm:
                frames.append(fm.group(1).strip())
        if frames:
            threads.append((tid, frames))
    return threads


def parse_dump_output(raw: str, dump_path: str, deep_raw: str = "") -> dict:
    d = {
        "dump_file":      os.path.basename(dump_path),
        "dump_path_full": dump_path,
        "raw":            raw,
    }

    d["session_time"] = _first(r"Debug session time:\s*(.+)", raw)
    d["uptime"]       = _first(r"System Uptime:\s*(.+)", raw)
    d["crash_utc"]    = parse_crash_time_utc(d["session_time"])

    d["os_version"]   = _first(r"OS_VERSION:\s*(\S+)", raw)
    d["os_name"]      = _first(r"OSNAME:\s*(.+)", raw)
    d["build_lab"]    = _first(r"BUILDLAB_STR:\s*(.+)", raw)
    d["cpu_count"]    = _first(r"Windows \d+ Kernel Version \d+ MP \((\d+) procs\)", raw)
    d["arch"]         = _first(r"Windows \d+ Kernel Version \d+ MP \(\d+ procs\) Free (\w+)", raw)
    d["kernel_ver"]   = _first(r"IMAGE_VERSION:\s*(\S+)", raw)
    d["bios"]         = _first(r"WER\.System\.BIOSRevision[^\n]*\n\s+Value:\s*(\S+)", raw)

    if   "Kernel Bitmap Dump"   in raw: d["dump_type"] = "Kernel Bitmap Dump"
    elif "Mini Kernel Dump"     in raw: d["dump_type"] = "Mini Kernel Dump"
    elif "Kernel Summary Dump"  in raw: d["dump_type"] = "Kernel Summary Dump"
    elif "Complete Memory Dump" in raw: d["dump_type"] = "Complete Memory Dump"
    else:                               d["dump_type"] = "Unknown"

    raw_code = _first(r"BUGCHECK_CODE:\s*(\w+)", raw)
    try:
        code_int = int(raw_code, 16)
    except ValueError:
        code_int = 0
    d["bugcheck_hex"]  = f"0x{code_int:02X}" if code_int else raw_code
    d["bugcheck_name"] = (
        _first(r"^([A-Z][A-Z0-9_]+)\s*\((?:0x)?[0-9a-fA-F]+\)", raw, re.MULTILINE)
        or bugcheck_name(code_int)
    )

    for i in range(1, 5):
        d[f"arg{i}"] = _first(rf"BUGCHECK_P{i}:\s*(\S+)", raw)

    arg_desc_block = re.search(r"Arguments:\s*\n((?:Arg\d:.*\n(?:\t.*\n)*)+)", raw)
    d["arg_descriptions"] = []
    if arg_desc_block:
        for line in arg_desc_block.group(1).splitlines():
            line = line.strip()
            if line:
                d["arg_descriptions"].append(line)

    d["failure_bucket"]   = _first(r"FAILURE_BUCKET_ID:\s*(.+)", raw)
    d["failure_hash"]     = _first(r"Failure\.Hash[^\n]*\n\s+Value:\s*(\S+)", raw)
    d["module_name"]      = _first(r"MODULE_NAME:\s*(\S+)", raw)
    d["image_name"]       = _first(r"IMAGE_NAME:\s*(\S+)", raw)
    d["symbol_name"]      = _first(r"SYMBOL_NAME:\s*(.+)", raw)
    d["memory_corruptor"] = _first(r"MEMORY_CORRUPTOR:\s*(\S+)", raw)
    d["process_name"]     = _first(r"PROCESS_NAME:\s*(\S+)", raw)
    d["faulting_thread"]  = _first(r"FAULTING_THREAD:\s*(\S+)", raw)
    d["ip_info"]          = _first(r"IP_IN_PAGED_CODE:\s*\n(.+)", raw)
    d["read_address"]     = _first(r"READ_ADDRESS:\s*(?:\S+\s+)?(\w{8,})", raw)
    d["write_address"]    = _first(r"WRITE_ADDRESS:\s*(?:\S+\s+)?(\w{8,})", raw)

    regions = {}
    for label, key in [("Arg1", "arg1"), ("Arg2", "arg2"), ("Arg3", "arg3"),
                        ("Read addr", "read_address"), ("Write addr", "write_address")]:
        v = d.get(key, "")
        if v and len(v) >= 8:
            r = classify_va(v)
            if r:
                regions[label] = (v, r)
    d["address_regions"] = regions

    stack_block = re.search(
        r"STACK_TEXT:\s*\n((?:.*\n)+?)(?:\n[A-Z_]+:|\Z)", raw
    )
    frames = []
    if stack_block:
        for line in stack_block.group(1).splitlines():
            line = line.strip()
            if not line:
                continue
            m = re.match(
                r"[\da-fA-F`]+\s+[\da-fA-F`]+\s+:\s+[\da-fA-F`\s]+:\s+(.+)", line
            )
            frames.append(m.group(1).strip() if m else line)
    d["stack_frames"] = frames

    d["registers"] = parse_registers(raw)
    d["modules"]           = parse_modules(raw)
    d["third_party_mods"]  = [m for m in d["modules"] if m["flagged"]]
    d["symbol_issues"] = parse_symbol_health(raw)
    d["customer_crash_count"] = _first(r"CUSTOMER_CRASH_COUNT:\s*(\d+)", raw)
    d["has_blackboxbsd"]      = "BLACKBOXBSD:" in raw
    d["has_blackboxntfs"]     = "BLACKBOXNTFS:" in raw
    d["has_blackboxpnp"]      = "BLACKBOXPNP:" in raw
    d["timed_out"]            = raw.startswith("[TIMEOUT]")
    d["error"]                = raw.startswith("[ERROR]")

    d["deep_raw"]       = deep_raw
    d["all_threads"]    = parse_all_thread_stacks(deep_raw) if deep_raw else []
    whea_m = re.search(r"(!whea.*?\n)((?:.*\n){0,40})", deep_raw, re.IGNORECASE)
    d["whea_output"]    = whea_m.group(0).strip() if whea_m else ""
    pool_m = re.search(r"(!pool.*?\n)((?:.*\n){0,20})", deep_raw, re.IGNORECASE)
    d["pool_output"]    = pool_m.group(0).strip() if pool_m else ""

    return d



def query_event_log(crash_utc: datetime.datetime,
                    before_min: int = 5, after_min: int = 1) -> list:
    start = crash_utc - datetime.timedelta(minutes=before_min)
    end   = crash_utc + datetime.timedelta(minutes=after_min)

    def iso(dt):
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    ps = f"""
$s = [DateTime]::Parse('{iso(start)}')
$e = [DateTime]::Parse('{iso(end)}')
try {{
    $ev = Get-WinEvent -FilterHashtable @{{LogName='System';StartTime=$s;EndTime=$e}} -EA Stop
    $ev | Select-Object `
        @{{N='time';    E={{$_.TimeCreated.ToUniversalTime().ToString('o')}}}},
        @{{N='id';      E={{$_.Id}}}},
        @{{N='level';   E={{$_.LevelDisplayName}}}},
        @{{N='source';  E={{$_.ProviderName}}}},
        @{{N='msg';     E={{$_.Message.Substring(0,[Math]::Min(250,$_.Message.Length))}}}} |
    ConvertTo-Json -Compress
}} catch {{}}
"""
    try:
        r = subprocess.run(
            ["powershell", "-NonInteractive", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=20,
            encoding="utf-8", errors="replace",
        )
        out = r.stdout.strip()
        if not out:
            return []
        data = json.loads(out)
        return data if isinstance(data, list) else [data]
    except Exception:
        return []



def _section(title: str):
    print(col(C.BLUE + C.BOLD, f"\n  [{title}]"))

def _kv(key: str, value, indent: int = 4, vc: str = ""):
    v = col(vc, str(value)) if vc and value else str(value or "-")
    print(f"{' ' * indent}{col(C.GREY, key + ':')} {v}")

def _crash_banner(index: int, fname: str, sev: str):
    sc = sev_color(sev)
    print()
    print(col(C.BOLD, f"  CRASH #{index}  |  ") +
          col(C.CYAN, fname) + "  " +
          col(sc + C.BOLD, f"[{sev}]"))



def print_summary(analyses: list):
    ok       = [a for a in analyses if not a["timed_out"] and not a["error"]]
    failed   = [a for a in analyses if a["timed_out"] or a["error"]]
    hw_blame = sum(1 for a in ok if (a.get("module_name") or "").lower() == "hardware")
    codes    = sorted({a["bugcheck_hex"] for a in ok if a["bugcheck_hex"]})
    procs    = sorted({a["process_name"] for a in ok if a["process_name"]})

    print(col(C.CYAN + C.BOLD, "\n  SUMMARY"))
    _kv("Dumps found",     len(analyses))
    _kv("Analysed OK",     len(ok))
    _kv("Failed/timeout",  len(failed), vc=C.RED if failed else "")
    _kv("Bugcheck codes",  ", ".join(codes))
    _kv("Faulting procs",  ", ".join(procs) or "-")
    _kv("Hardware-blamed", hw_blame, vc=C.RED if hw_blame else "")


def print_timeline(analyses: list):
    dates = []
    for a in analyses:
        if a.get("crash_utc"):
            dates.append(a["crash_utc"].date())
    if len(dates) < 2:
        return

    counts   = Counter(dates)
    min_date = min(dates)
    max_date = max(dates)
    span     = (max_date - min_date).days

    _section("CRASH TIMELINE (UTC dates)")
    max_cnt = max(counts.values(), default=1)
    for i in range(span + 1):
        day = min_date + datetime.timedelta(days=i)
        cnt = counts.get(day, 0)
        bar = col(C.RED, "#" * cnt) if cnt else col(C.GREY, ".")
        label = col(C.GREY, day.strftime("%Y-%m-%d"))
        print(f"    {label}  {bar}")


def print_dedup(analyses: list):
    ok = [a for a in analyses if not a["timed_out"] and not a["error"]]
    by_hash = {}
    for a in ok:
        h = a.get("failure_hash") or a.get("failure_bucket") or "unknown"
        by_hash.setdefault(h, []).append(a)

    recurring = {h: v for h, v in by_hash.items() if len(v) > 1}
    if not recurring:
        return

    _section("RECURRING CRASHES (same failure hash)")
    for h, group in recurring.items():
        files = ", ".join(g["dump_file"] for g in group)
        bc    = group[0].get("bugcheck_name", "")
        bkt   = group[0].get("failure_bucket", "")
        print(f"    {col(C.YELLOW, f'x{len(group)}')}  {col(C.WHITE, bc)}  "
              f"{col(C.GREY, bkt)}")
        print(f"         files: {col(C.GREY, files)}")
        print(f"         hash:  {col(C.GREY, h)}")


def print_cross_patterns(analyses: list):
    ok = [a for a in analyses if not a["timed_out"] and not a["error"]]
    if not ok:
        return

    _section("CROSS-CRASH PATTERNS")

    code_counts   = Counter(a["bugcheck_hex"]  for a in ok if a["bugcheck_hex"])
    module_counts = Counter(a["module_name"]   for a in ok if a["module_name"])
    bucket_counts = Counter(a["failure_bucket"] for a in ok if a["failure_bucket"])
    proc_counts   = Counter(a["process_name"]  for a in ok if a["process_name"])

    if code_counts:
        print(f"\n  {col(C.GREY, 'Bugcheck codes:')}")
        for code, cnt in code_counts.most_common():
            try:
                name = bugcheck_name(int(code, 16))
            except ValueError:
                name = ""
            bar = col(C.RED if cnt > 1 else C.GREY, "#" * cnt)
            print(f"    {col(C.WHITE, code):<12} {name:<42} {bar}")

    if module_counts:
        print(f"\n  {col(C.GREY, 'Module blamed:')}")
        for mod, cnt in module_counts.most_common():
            vc = C.RED if mod.lower() == "hardware" else \
                 C.YELLOW if mod.lower() in ("nt","ntkrnlmp") else C.WHITE
            print(f"    {col(vc, mod):<40} x{cnt}")

    if bucket_counts:
        print(f"\n  {col(C.GREY, 'Failure buckets:')}")
        for b, c in bucket_counts.most_common():
            print(f"    {col(C.GREY, b):<52} x{c}")

    if proc_counts:
        print(f"\n  {col(C.GREY, 'Faulting processes:')}")
        for p, c in proc_counts.most_common():
            print(f"    {col(C.CYAN, p):<30} x{c}")


def print_crash(index: int, a: dict, show_events: bool = True):
    sev = severity_label(a)
    sc  = sev_color(sev)

    _crash_banner(index, a["dump_file"], sev)

    if a["timed_out"] or a["error"]:
        print(col(C.RED, f"  {a['raw'][:200]}"))
        return

    _section("IDENTIFICATION")
    _kv("File",         a["dump_file"])
    _kv("Type",         a["dump_type"])
    _kv("Timestamp",    a["session_time"])
    _kv("Uptime",       a["uptime"])
    _kv("OS",           f"{a.get('os_name','')} {a.get('os_version','')}  "
                        f"({a.get('build_lab','')})")
    _kv("Kernel",       a.get("kernel_ver", ""))
    _kv("CPUs",         f"{a.get('cpu_count','')} x {a.get('arch','')}")
    _kv("BIOS",         a.get("bios", ""))

    _section("BUGCHECK")
    bc_str = f"{a.get('bugcheck_hex','')}  {a.get('bugcheck_name','')}"
    print(f"    {col(sc + C.BOLD, bc_str)}")
    for idx in range(1, 5):
        v = a.get(f"arg{idx}", "")
        if v:
            _kv(f"  Arg{idx}", v, indent=4, vc=C.WHITE)
    if a.get("arg_descriptions"):
        print()
        for line in a["arg_descriptions"]:
            print(f"      {col(C.GREY, line)}")

    _section("ATTRIBUTION")
    _kv("Process",     a.get("process_name", ""), vc=C.CYAN)
    _kv("Thread",      a.get("faulting_thread", ""))
    _kv("Module",      a.get("module_name", ""),  vc=sc)
    _kv("Image",       a.get("image_name", ""))
    _kv("Symbol",      a.get("symbol_name", ""))
    _kv("Bucket",      a.get("failure_bucket", ""))
    _kv("Hash",        a.get("failure_hash", ""), vc=C.GREY)
    _kv("Mem corrupt", a.get("memory_corruptor", ""),
        vc=C.RED if a.get("memory_corruptor") else "")
    if a.get("ip_info"):
        _kv("Fault IP",  a["ip_info"], vc=C.YELLOW)
    if a.get("read_address"):
        _kv("Read @",    a["read_address"], vc=C.YELLOW)
    if a.get("write_address"):
        _kv("Write @",   a["write_address"], vc=C.RED)

    regions = a.get("address_regions", {})
    if regions:
        _section("MEMORY REGIONS")
        for label, (addr, region) in regions.items():
            print(f"    {col(C.GREY, f'{label:<12}')} {col(C.WHITE, addr)}  "
                  f"{col(C.CYAN, region)}")

    frames = a.get("stack_frames", [])
    if frames:
        _section("CALL STACK")
        for depth, frame in enumerate(frames):
            indent = "    " + "  " * min(depth, 6)
            fc = C.RED if depth == 0 or "KeBugCheck" in frame else \
                 C.YELLOW if depth <= 2 else C.GREY
            print(f"{indent}{col(C.DIM, str(depth)+':')} {col(fc, frame)}")

    regs = a.get("registers", {})
    if regs:
        _section("REGISTERS AT CRASH")
        keys = ["rip","rsp","rbp","rax","rbx","rcx","rdx",
                "r8","r9","r10","r11","r12","r13","r14","r15","efl","cr3"]
        parts = []
        for k in keys:
            if k in regs:
                vc = C.YELLOW if k == "rip" else C.WHITE
                parts.append(f"{col(C.GREY, k+'=')} {col(vc, regs[k])}")
        for i in range(0, len(parts), 3):
            print("    " + "   ".join(parts[i:i+3]))

    tp = a.get("third_party_mods", [])
    if tp:
        _section(f"THIRD-PARTY MODULES ({len(tp)} found)")
        for mod in tp:
            flag = col(C.RED, " [!]") if mod["flagged"] else ""
            size_str = f"{mod['size_kb']} KB"
            print(f"    {col(C.YELLOW, mod['name']):<20} "
                  f"{col(C.GREY, size_str):<10} "
                  f"{col(C.WHITE, mod['path'])}{flag}")

    issues = a.get("symbol_issues", [])
    if issues:
        _section("SYMBOL ISSUES")
        for issue in issues:
            print(f"    {col(C.YELLOW, issue)}")

    if a.get("whea_output"):
        _section("WHEA HARDWARE ERROR")
        for line in a["whea_output"].splitlines()[:30]:
            print(f"    {col(C.GREY, line)}")

    if a.get("pool_output"):
        _section("POOL ALLOCATION")
        for line in a["pool_output"].splitlines()[:20]:
            print(f"    {col(C.GREY, line)}")

    all_threads = a.get("all_threads", [])
    if all_threads:
        _section(f"ALL THREAD STACKS ({len(all_threads)} threads)")
        for tid, tframes in all_threads[:20]:
            non_idle = [f for f in tframes
                        if not any(x in f for x in ("KiIdleLoop","SwapContext"))]
            if non_idle:
                print(f"    {col(C.CYAN, 'Thread ' + tid)}")
                for tf in non_idle[:5]:
                    print(f"      {col(C.GREY, tf)}")

    if show_events and a.get("crash_utc"):
        events = query_event_log(a["crash_utc"])
        if events:
            _section(f"SYSTEM EVENT LOG (5 min before crash, {len(events)} events)")
            for ev in events:
                eid    = ev.get("id", "?")
                level  = ev.get("level", "")
                source = ev.get("source", "")
                msg    = (ev.get("msg") or "").replace("\n", " ")[:120]
                lc = C.RED    if "error"   in level.lower() else \
                     C.YELLOW if "warning" in level.lower() else C.GREY
                print(f"    {col(C.GREY, ev.get('time','')[:19])}  "
                      f"{col(lc, f'ID {eid:<5}')}  "
                      f"{col(C.CYAN, source[:30]):<32}  "
                      f"{col(C.GREY, msg)}")


def build_report(analyses: list, dump_dir: str, sym: str, show_events: bool = True):
    now = datetime.datetime.now()
    print()
    print(col(C.CYAN + C.BOLD, "  WINDOWS KERNEL CRASH DUMP ANALYSIS"))
    _kv("Directory",  dump_dir)
    _kv("Symbols",    sym)
    _kv("Generated",  now.strftime("%Y-%m-%d %H:%M:%S"))

    print_summary(analyses)
    print_timeline(analyses)
    print_dedup(analyses)

    ok = [a for a in analyses if not a["timed_out"] and not a["error"]]
    for i, a in enumerate(analyses, 1):
        print_crash(i, a, show_events=show_events)

    print_cross_patterns(analyses)
    print()
    print(col(C.GREY, f"  Done.  {len(analyses)} dump(s) processed."))



def export_json(analyses: list, path: str):
    out = []
    for a in analyses:
        entry = {k: v for k, v in a.items()
                 if k not in ("raw", "deep_raw")}
        if entry.get("crash_utc"):
            entry["crash_utc"] = entry["crash_utc"].isoformat()
        out.append(entry)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, default=str)
    print(col(C.GREEN, f"\n  JSON written -> {path}"))



def watch_mode(dump_dir: str, cdb: str, sym: str,
               timeout: int, deep: bool, show_events: bool):
    seen = set()
    for root, _, files in os.walk(dump_dir):
        for f in files:
            if f.lower().endswith(".dmp"):
                seen.add(os.path.join(root, f))

    print(col(C.CYAN, f"\n[WATCH] Monitoring {dump_dir}  (Ctrl+C to stop)"))
    print(col(C.GREY,  "        Polling every 3 s - will analyse any new .dmp file\n"))

    try:
        while True:
            time.sleep(3)
            current = set()
            for root, _, files in os.walk(dump_dir):
                for f in files:
                    if f.lower().endswith(".dmp"):
                        current.add(os.path.join(root, f))

            for dp in sorted(current - seen):
                seen.add(dp)
                size_mb = os.path.getsize(dp) / (1024 * 1024)
                ts = datetime.datetime.now().strftime("%H:%M:%S")
                print(col(C.YELLOW + C.BOLD,
                           f"\n[{ts}] NEW DUMP: {dp}  ({size_mb:.1f} MB)"))
                raw = run_cdb(cdb, dp, sym, timeout)
                deep_raw = ""
                parsed = parse_dump_output(raw, dp)
                if deep:
                    deep_raw = run_cdb_deep(
                        cdb, dp, sym,
                        parsed.get("bugcheck_hex", ""),
                        {f"arg{i}": parsed.get(f"arg{i}") for i in range(1, 5)},
                        parsed.get("dump_type", ""),
                    )
                    parsed = parse_dump_output(raw, dp, deep_raw)
                print_crash(1, parsed, show_events=show_events)
    except KeyboardInterrupt:
        print(col(C.GREY, "\n[WATCH] Stopped."))



def analyse_one(cdb: str, dp: str, sym: str,
                timeout: int, deep: bool) -> dict:
    raw      = run_cdb(cdb, dp, sym, timeout)
    parsed   = parse_dump_output(raw, dp)
    deep_raw = ""
    if deep and not parsed["timed_out"] and not parsed["error"]:
        deep_raw = run_cdb_deep(
            cdb, dp, sym,
            parsed.get("bugcheck_hex", ""),
            {f"arg{i}": parsed.get(f"arg{i}") for i in range(1, 5)},
            parsed.get("dump_type", ""),
        )
        parsed = parse_dump_output(raw, dp, deep_raw)
    return parsed


def analyse_sequential(dump_files: list, cdb: str, sym: str,
                        timeout: int, deep: bool) -> list:
    results = []
    for i, dp in enumerate(dump_files, 1):
        fname   = os.path.basename(dp)
        size_mb = os.path.getsize(dp) / (1024 * 1024)
        print(f"[{i}/{len(dump_files)}] {fname}  ({size_mb:.0f} MB) ...", flush=True)
        parsed = analyse_one(cdb, dp, sym, timeout, deep)
        results.append(parsed)
        status = ("TIMEOUT" if parsed["timed_out"] else
                  "ERROR"   if parsed["error"]     else
                  f"{parsed.get('bugcheck_hex','')} {parsed.get('bugcheck_name','')}")
        sev = severity_label(parsed)
        print(f"         {col(sev_color(sev), status)}"
              f"  proc={parsed.get('process_name','?')}"
              f"  mod={parsed.get('module_name','?')}")
    return results


def analyse_parallel(dump_files: list, cdb: str, sym: str,
                      timeout: int, deep: bool) -> list:
    order  = {dp: i for i, dp in enumerate(dump_files)}
    results = [None] * len(dump_files)

    print(f"Running {len(dump_files)} dumps in parallel ...", flush=True)
    with ThreadPoolExecutor(max_workers=min(len(dump_files), 8)) as ex:
        futures = {ex.submit(analyse_one, cdb, dp, sym, timeout, deep): dp
                   for dp in dump_files}
        for fut in as_completed(futures):
            dp     = futures[fut]
            parsed = fut.result()
            idx    = order[dp]
            results[idx] = parsed
            sev    = severity_label(parsed)
            status = ("TIMEOUT" if parsed["timed_out"] else
                      "ERROR"   if parsed["error"]     else
                      f"{parsed.get('bugcheck_hex','')} {parsed.get('bugcheck_name','')}")
            print(f"  done: {col(C.CYAN, os.path.basename(dp)):<40} "
                  f"{col(sev_color(sev), status)}")
    return results



def main():
    parser = argparse.ArgumentParser(
        description="Windows kernel crash dump analyser",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("dump_dir", nargs="?", default=None,
                        help="Directory to scan for .dmp files (default: script dir)")
    parser.add_argument("--sym",       default=DEFAULT_SYM, metavar="PATH",
                        help="WinDbg symbol path")
    parser.add_argument("--timeout",   type=int, default=180, metavar="N",
                        help="Per-dump CDB timeout in seconds (default: 180)")
    parser.add_argument("--json",      dest="json_out", default=None, metavar="FILE",
                        help="Write structured JSON output to FILE")
    parser.add_argument("--watch",     action="store_true",
                        help="Monitor dump_dir for new dumps and analyse live")
    parser.add_argument("--parallel",  action="store_true",
                        help="Analyse all dumps simultaneously")
    parser.add_argument("--deep",      action="store_true",
                        help="Second-pass per dump: !whea / !pool / ~*kb")
    parser.add_argument("--no-color",  action="store_true",
                        help="Disable ANSI colour output")
    parser.add_argument("--no-events", action="store_true",
                        help="Skip Windows Event Log correlation")
    args = parser.parse_args()

    global _USE_COLOR
    if args.no_color or not sys.stdout.isatty():
        _USE_COLOR = False
    else:
        _enable_win_ansi()

    dump_dir = os.path.abspath(
        args.dump_dir or os.path.dirname(os.path.abspath(__file__))
    )
    if not os.path.isdir(dump_dir):
        sys.exit(f"ERROR: '{dump_dir}' is not a valid directory.")

    dump_files = []
    for root, _, files in os.walk(dump_dir):
        for f in files:
            if f.lower().endswith(".dmp"):
                dump_files.append(os.path.join(root, f))
    dump_files.sort(key=lambda p: (os.path.dirname(p) == dump_dir, p))

    if not dump_files:
        sys.exit(f"No .dmp files found under '{dump_dir}'.")

    print(col(C.CYAN, f"\nFound {len(dump_files)} dump file(s):"))
    for f in dump_files:
        print(f"  {col(C.GREY, f)}  ({os.path.getsize(f)/1024/1024:.1f} MB)")

    cdb = find_cdb()
    print(col(C.GREY, f"\nDebugger : {cdb}"))
    print(col(C.GREY, f"Symbols  : {args.sym}"))
    if args.deep:
        print(col(C.YELLOW, "Deep mode: ON  (!whea / !pool / ~*kb)"))
    print()

    if args.watch:
        watch_mode(dump_dir, cdb, args.sym, args.timeout, args.deep,
                   not args.no_events)
        return

    if args.parallel:
        analyses = analyse_parallel(dump_files, cdb, args.sym,
                                    args.timeout, args.deep)
    else:
        analyses = analyse_sequential(dump_files, cdb, args.sym,
                                      args.timeout, args.deep)

    build_report(analyses, dump_dir, args.sym, show_events=not args.no_events)

    if args.json_out:
        export_json(analyses, args.json_out)


if __name__ == "__main__":
    main()
