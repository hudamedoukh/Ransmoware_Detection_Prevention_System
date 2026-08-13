import json
import ctypes

# تحميل ملف الـ APIs
with open("api_mapping_dict.json", "r") as f:
    api_dict = json.load(f)

# أشهر DLLs
DLLS = [
    "ntdll.dll",
    "kernel32.dll",
    "KernelBase.dll",
    "advapi32.dll",
    "user32.dll",
    "ws2_32.dll",
    "wininet.dll",
    "winhttp.dll",
    "crypt32.dll",
    "ole32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "dnsapi.dll",
    "secur32.dll",
    "netapi32.dll",
    "cabinet.dll",
    "urlmon.dll",
]

modules = {}

for dll in DLLS:
    try:
        lib = ctypes.WinDLL(dll)
    except Exception:
        continue

    found = []

    for api in api_dict.keys():
        try:
            getattr(lib, api)
            found.append(api)
        except AttributeError:
            pass

    if found:
        modules[dll] = found
        print(f"{dll}: {len(found)} APIs")

# حفظ الملف
with open("api_modules.json", "w") as f:
    json.dump(modules, f, indent=4)

print("\nDone.")