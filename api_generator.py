import json

# ==========================================================
# Load API Mapping
# ==========================================================

with open("Build_Dataset/api_mapping_dict.json", "r", encoding="utf-8") as f:
    api_dict = json.load(f)

# ==========================================================
# DLL Candidates
# ==========================================================

DLLS = [
    "ntdll.dll",
    "kernel32.dll",
    "KernelBase.dll",
    "advapi32.dll",
    "ws2_32.dll",
    "user32.dll",
    "ole32.dll",
    "shell32.dll",
    "bcrypt.dll",
    "crypt32.dll",
    "rpcrt4.dll",
    "wininet.dll",
    "winhttp.dll",
]

# ==========================================================
# Start JS
# ==========================================================

js = []

js.append("""
const MAX_CALLS = 100;

let apiCalls = [];

function record(api){

    if(apiCalls.length >= MAX_CALLS)
        return;

    apiCalls.push(api);

    send(api);

}
""")

# ==========================================================
# Generate Hooks
# ==========================================================

for api in api_dict.keys():

    for api in api_dict.keys():

        js.append(f"""

    (function(){{

        const dlls = {json.dumps(DLLS)};

        let found = false;

        for(let i = 0; i < dlls.length; i++){{

            try{{

                var addr = Module.findExportByName(
                    dlls[i],
                    "{api}"
                );

                if(addr){{

                    send({{
                        type: "hooked",
                        api: "{api}",
                        dll: dlls[i]
                    }});

                    Interceptor.attach(addr, {{
                        onEnter: function(args){{
                            record("{api}");
                        }}
                    }});

                    found = true;

                    break;
                }}

            }}

            catch(err){{}}

        }}

        if(!found){{
            send({{
                type: "missing",
                api: "{api}"
            }});
        }}

    }})();

    """)

# ==========================================================
# Save
# ==========================================================

with open("hook.js", "w", encoding="utf-8") as f:
    f.write("\n".join(js))

print("=" * 60)
print("Hook Generated Successfully")
print("=" * 60)
print("Total APIs :", len(api_dict))
print("Output File : hook.js")