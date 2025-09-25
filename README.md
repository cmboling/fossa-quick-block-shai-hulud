# FOSSA Quality Policy Block Rule Creator

This script creates or updates a FOSSA quality policy with block rules for all Shai-Hulud impacted packages.

## Setup

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Set your FOSSA API key:**
   ```bash
   export FOSSA_API_KEY="your-fossa-api-key-here"
   ```

3. **Ensure you have the locators file:**
   - The script expects `all-shai-hulud-locators.txt` in the same directory
   - This file should contain one locator per line

## Usage

### Create New Policy
```bash
python create_block_policy.py
```

### Custom Policy Name
```bash
python create_block_policy.py --policy-name "Custom Shai-Hulud Block Policy"
```

### Update Existing Policy
```bash
python create_block_policy.py --update --policy-name "Existing Policy Name"
```

### Dry Run (Preview)
```bash
python create_block_policy.py --dry-run
```

### Custom Locators File
```bash
python create_block_policy.py --locators-file custom-locators.txt
```

### Different FOSSA Instance
```bash
python create_block_policy.py --base-url https://your-fossa-instance.com
```

## Command Line Options

- `--api-key, -k`: FOSSA API key (or set FOSSA_API_KEY env var)
- `--base-url, -u`: FOSSA base URL (default: https://app.fossa.com)
- `--locators-file, -f`: File containing locators (default: all-shai-hulud-locators.txt)
- `--policy-name, -p`: Custom policy name
- `--update`: Update existing policy instead of creating new
- `--dry-run`: Preview what would be done without making changes

## What the Script Does

1. **Loads locators** from the specified file (512 Shai-Hulud packages)
2. **Parses each locator** to extract package name and version
3. **Creates block rules** for each package:
   - Rule type: `deny`
   - Target: NPM package by name
   - Version constraint: Exact version match
   - Reason: "Shai-Hulud attack - malicious package blocked for security"
4. **Creates or updates** the quality policy in FOSSA
5. **Provides policy URL** for easy access

## Example Output

```
✅ Loaded 512 locators from all-shai-hulud-locators.txt
📋 Fetching existing policies...
✅ Found 15 existing policies
✅ Created 512 block rules
🔨 Creating new policy: Shai-Hulud Security Block Policy
✅ Created policy: POL-12345

🎉 Success!
Policy ID: POL-12345
Policy Name: Shai-Hulud Security Block Policy
Rules: 512
URL: https://app.fossa.com/projects/policy/POL-12345
```

## Policy Structure

Each blocked package creates a rule like:
```json
{
  "type": "deny",
  "targets": [
    {
      "type": "dependency", 
      "packageSpec": {
        "type": "npm",
        "name": "@ctrl/deluge"
      }
    }
  ],
  "ruleLogic": {
    "operator": "AND",
    "filters": [
      {
        "type": "version",
        "operator": "=", 
        "value": "7.2.2"
      }
    ]
  },
  "title": "Block Shai-Hulud: @ctrl/deluge",
  "reason": "Shai-Hulud attack - malicious package @ctrl/deluge blocked for security"
}
```

## Security Note

This script creates **deny rules** that will:
- **Block** any projects using these exact package versions
- **Fail** builds/scans that include these packages
- **Alert** teams about security violations

Make sure you understand the impact before applying to production projects.

## Troubleshooting

**"Policy already exists" error:**
- Use `--update` flag to add rules to existing policy
- Or use `--policy-name` to create with different name

**"Authentication failed" error:**
- Check your FOSSA API key
- Ensure you have policy creation permissions

**"No valid rules created" error:**
- Check the locators file format
- Ensure locators follow `npm+package$version` format