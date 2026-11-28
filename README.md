# VulnSense

VulnSense is a Visual Studio Code extension prototype that checks code for selected patterns associated with cross-site scripting (XSS). When it finds a matching pattern, it can show a warning and suggest safer code.

**VulnSense is a basic pattern checker, not a complete security scanner.** A clean result does not prove that code is safe.

## What it checks

The extension uses regular expression rules to look for selected patterns, including:

- Assignments to unsafe DOM sinks such as `innerHTML` and `outerHTML`
- Some potentially unsafe URL assignments
- Some patterns involving sanitizing and then decoding input
- Some SQL `INSERT` or `UPDATE` statements containing script-like content

The SQL rule is limited. It does **not** provide general SQL injection detection.

## Requirements

- Visual Studio Code 1.93 or later
- Node.js and npm

## Set up the project

Open the project folder in VS Code. In the integrated terminal, run:

```bash
npm ci --ignore-scripts
npm run compile
```

The first command installs the locked development dependencies. The second compiles the TypeScript files into the `out` folder.

## Run the extension in VS Code

1. Open **Run and Debug** in VS Code.
2. Create a `launch.json` file if one does not already exist.
3. Add this configuration:

```json
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "Run VulnSense Extension",
      "type": "extensionHost",
      "request": "launch",
      "args": ["--extensionDevelopmentPath=${workspaceFolder}"],
      "outFiles": ["${workspaceFolder}/out/**/*.js"]
    }
  ]
}
```

4. Save the file and press **F5**. VS Code opens a separate Extension Development Host window.
5. In that window, press **Cmd+Shift+P** on macOS and run **Vulnsense: Analyze Code Input for XSS**.
6. Enter a code snippet to scan. The extension opens a parsed `.js` or `.sql` file with the result.

## Manual checks performed

These sample checks were run in the Extension Development Host:

| Sample | Observed result |
|---|---|
| `element.innerHTML = userInput;` | Showed a “Writing to Unsafe DOM Sinks” alert and suggested using `textContent`. |
| `element.textContent = userInput;` | Showed “Code looks clean — no XSS hazards detected.” |

These checks confirm the observed behavior for those two snippets only. They do not measure how accurately the extension detects vulnerabilities in real projects.

## Limitations

- Rules are pattern-based and may miss issues or flag code that is safe in context.
- A “code looks clean” message means no configured pattern matched; it is not a security guarantee.
- The SQL rule is narrow and should not be treated as a SQL injection scanner.
- The repository does not currently include an automated test suite.

## Repository structure

```text
src/
  checking.ts   # Pattern rules, diagnostics, and warning details
  extension.ts  # VS Code commands and extension activation
package.json    # Extension metadata and project scripts
tsconfig.json   # TypeScript compiler settings
```
