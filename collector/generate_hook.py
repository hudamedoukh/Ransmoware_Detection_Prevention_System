import json

INPUT_FILE = "api_modules.json"
OUTPUT_FILE = "hook.js"

with open(INPUT_FILE, "r") as f:
    modules = json.load(f)

lines = []

# Header
lines.append("""
function hook(moduleName, funcName) {

    try {

        const module = Process.getModuleByName(moduleName);

        const addr = module.findExportByName(funcName);

        if (addr === null)
            return;

        Interceptor.attach(addr, {

            onEnter: function(args) {

                send({
                    pid: Process.id,
                    process: Process.name,
                    module: moduleName,
                    api: funcName
                });

            }

        });

    } catch (e) {

    }

}
""")

# Generate Hooks
for module, apis in modules.items():

    lines.append(f"\n// {module}\n")

    for api in apis:
        lines.append(f'hook("{module}", "{api}");')

with open(OUTPUT_FILE, "w", encoding="utf8") as f:
    f.write("\n".join(lines))

print(f"[+] Generated {OUTPUT_FILE}")