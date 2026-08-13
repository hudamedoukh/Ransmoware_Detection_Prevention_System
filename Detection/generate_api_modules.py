import json

with open("api_mapping_dict.json", "r") as f:
    api_map = json.load(f)

modules = {
    "kernel32.dll": [],
    "ntdll.dll": [],
    "advapi32.dll": [],
    "user32.dll": [],
    "ws2_32.dll": [],
    "wininet.dll": [],
    "crypt32.dll": [],
    "ole32.dll": [],
    "winhttp.dll": [],
    "shell32.dll": [],
    "dnsapi.dll": [],
}

for api in api_map.keys():

    if api.startswith(("Nt", "Rtl", "Ldr")):
        modules["ntdll.dll"].append(api)

    elif api.startswith(("Reg", "Crypt", "LookupPrivilege",
                          "OpenSCManager", "CreateService",
                          "DeleteService", "StartService",
                          "ControlService", "EnumServices",
                          "OpenService", "LookupAccount",
                          "Lsa")):
        modules["advapi32.dll"].append(api)

    elif api.startswith(("MessageBox","FindWindow","SetWindowsHook",
                          "UnhookWindowsHook","GetKeyboard",
                          "GetCursor","PostMessage",
                          "SendNotify","DrawText",
                          "EnumWindows","TaskDialog",
                          "SystemParameters")):
        modules["user32.dll"].append(api)

    elif api.startswith(("Internet","Http")):
        modules["wininet.dll"].append(api)

    elif api.startswith(("WSA","socket","bind","listen",
                          "accept","recv","send",
                          "connect","closesocket",
                          "shutdown","select",
                          "getaddr","gethost",
                          "getsock","setsock",
                          "ioctl")):
        modules["ws2_32.dll"].append(api)

    elif api.startswith(("WinHttp",)):
        modules["winhttp.dll"].append(api)

    elif api.startswith(("Dns",)):
        modules["dnsapi.dll"].append(api)

    elif api.startswith(("SH","Shell")):
        modules["shell32.dll"].append(api)

    elif api.startswith(("Cert",)):
        modules["crypt32.dll"].append(api)

    elif api.startswith(("Co","Ole","CLSID")):
        modules["ole32.dll"].append(api)

    else:
        modules["kernel32.dll"].append(api)

with open("api_modules.py","w") as f:

    f.write("API_MODULES = {\n\n")

    for dll, apis in modules.items():

        f.write(f'    "{dll}": [\n')

        for api in sorted(set(apis)):
            f.write(f'        "{api}",\n')

        f.write("    ],\n\n")

    f.write("}\n")

print("Done.")