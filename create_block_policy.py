#!/usr/bin/env python3
"""
FOSSA Quality Policy Block Rule Creator
Creates or updates a quality policy with block rules for Shai-Hulud impacted packages.
"""

import os
import sys
import json
import requests
import argparse
from typing import List, Dict, Any
import time

class FossaPolicyManager:
    def __init__(self, api_key: str, base_url: str = "https://app.fossa.com"):
        """Initialize FOSSA API client."""
        self.api_key = api_key
        self.base_url = base_url.rstrip('/')
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        
    def _make_request(self, method: str, endpoint: str, data: Dict = None) -> Dict:
        """Make API request to FOSSA."""
        url = f"{self.base_url}/api/{endpoint}"
        
        try:
            if method.upper() == "GET":
                response = requests.get(url, headers=self.headers, timeout=30)
            elif method.upper() == "POST":
                response = requests.post(url, headers=self.headers, json=data, timeout=30)
            elif method.upper() == "PUT":
                response = requests.put(url, headers=self.headers, json=data, timeout=30)
            elif method.upper() == "DELETE":
                response = requests.delete(url, headers=self.headers, timeout=30)
            else:
                raise ValueError(f"Unsupported HTTP method: {method}")
            
            response.raise_for_status()
            return response.json() if response.content else {}
            
        except requests.RequestException as e:
            print(f"❌ API request failed: {e}")
            if hasattr(e, 'response') and e.response is not None:
                print(f"Response: {e.response.text}")
            sys.exit(1)
    
    def load_locators_from_file(self, file_path: str) -> List[str]:
        """Load locators from text file."""
        try:
            with open(file_path, 'r') as f:
                locators = [line.strip() for line in f if line.strip()]
            print(f"✅ Loaded {len(locators)} locators from {file_path}")
            return locators
        except FileNotFoundError:
            print(f"❌ File not found: {file_path}")
            sys.exit(1)
        except Exception as e:
            print(f"❌ Error reading file: {e}")
            sys.exit(1)
    
    def get_policies(self) -> List[Dict]:
        """Get list of all quality policies."""
        print("📋 Fetching existing policies...")
        try:
            response = self._make_request("GET", "policies")
            # Handle both possible response formats
            if isinstance(response, list):
                policies = response
            elif isinstance(response, dict) and 'policies' in response:
                policies = response['policies']
            else:
                policies = []
            
            print(f"✅ Found {len(policies)} existing policies")
            return policies
        except Exception as e:
            print(f"❌ Error fetching policies: {e}")
            return []
    
    def find_policy_by_name(self, name: str) -> Dict:
        """Find policy by name."""
        policies = self.get_policies()
        print(f"🔍 Looking for policy named: '{name}'")
        
        # Debug: show available policy names
        if policies:
            available_names = [p.get('title', 'Unnamed') for p in policies]
            print(f"Available policies: {available_names}")
        
        for policy in policies:
            policy_title = policy.get('title', '')
            if policy_title.lower() == name.lower():
                print(f"✅ Found existing policy: {policy_title} (ID: {policy.get('id')})")
                return policy
        
        print(f"❌ Policy '{name}' not found")
        return None
    
    def create_block_rules(self, locators: List[str]) -> List[Dict]:
        """Create block rules from locators using FOSSA blacklisted_dependency format."""
        rules = []
        
        for locator in locators:
            # Parse locator format: npm+package-name$version
            if not locator.startswith('npm+'):
                continue
                
            try:
                # Extract package and version from locator
                locator_part = locator[4:]  # Remove 'npm+' prefix
                if '$' in locator_part:
                    package, version = locator_part.rsplit('$', 1)
                else:
                    package = locator_part
                    version = None
                
                rule = {
                    "type": "blacklisted_dependency",
                    "notes": f"Shai-Hulud attack - malicious package {package} blocked for security",
                    "dependencyOutdatedType": None,
                    "dependencyOutdatedVersionPart": None,
                    "dependencyOutdatedVersionDiff": None,
                    "dependencyFilterName": package,
                    "dependencyFilterVersionType": "EQUAL" if version else "ALL",
                    "dependencyFilterStartVersion": version if version else None,
                    "dependencyFilterEndVersion": "" if version else None,
                    "enabled": True,
                    "packageProjectLocator": None,
                    "abandonedMonthsCutoff": None,
                    "deniedExtensions": None
                }
                
                rules.append(rule)
                
            except Exception as e:
                print(f"⚠️  Warning: Could not parse locator {locator}: {e}")
                continue
        
        print(f"✅ Created {len(rules)} block rules")
        return rules
    
    def create_policy(self, name: str, description: str, rules: List[Dict]) -> Dict:
        """Create a new quality policy."""
        print(f"🔨 Creating new policy: {name}")
        
        policy_data = {
            "title": name,
            "type": "QUALITY",
            "description": description,
            "rules": rules,
            "default": False
        }
        
        try:
            response = self._make_request("POST", "policies", policy_data)
            print(f"✅ Created policy: {response.get('id')}")
            return response
        except Exception as e:
            print(f"❌ Error creating policy: {e}")
            sys.exit(1)
    
    def update_policy(self, policy_id: str, rules: List[Dict]) -> Dict:
        """Update existing policy with new rules."""
        print(f"🔄 Updating policy: {policy_id}")
        
        # Get current policy rules using the correct endpoint
        try:
            current_rules_response = self._make_request("GET", f"policies/{policy_id}/rules")
            # Handle both response formats
            if isinstance(current_rules_response, list):
                existing_rules = current_rules_response
            else:
                existing_rules = current_rules_response.get('rules', [])
        except Exception as e:
            print(f"⚠️  Could not fetch existing rules: {e}")
            existing_rules = []
        
        print(f"📋 Found {len(existing_rules)} existing rules")
        
        # Deduplicate rules by creating a set of existing rule signatures
        existing_signatures = set()
        for rule in existing_rules:
            if rule.get('type') == 'blacklisted_dependency':
                name = rule.get('dependencyFilterName', '')
                version = rule.get('dependencyFilterStartVersion', '')
                version_type = rule.get('dependencyFilterVersionType', '')
                signature = f"{name}|{version}|{version_type}"
                existing_signatures.add(signature)
        
        # Filter out duplicate rules
        new_rules = []
        duplicates_count = 0
        
        for rule in rules:
            name = rule.get('dependencyFilterName', '')
            version = rule.get('dependencyFilterStartVersion', '')
            version_type = rule.get('dependencyFilterVersionType', '')
            signature = f"{name}|{version}|{version_type}"
            
            if signature in existing_signatures:
                duplicates_count += 1
            else:
                new_rules.append(rule)
                existing_signatures.add(signature)  # Avoid duplicates within new rules too
        
        print(f"🔍 Skipping {duplicates_count} duplicate rules")
        print(f"➕ Adding {len(new_rules)} new rules")
        
        if not new_rules:
            print("✅ No new rules to add - all rules already exist")
            policy_info = self._make_request("GET", f"policies/{policy_id}")
            policy_info['rules'] = existing_rules
            return policy_info
        
        # Merge existing rules with new unique rules
        all_rules = existing_rules + new_rules
        
        try:
            # Use the correct endpoint for updating rules
            response = self._make_request("PUT", f"policies/{policy_id}/rules", all_rules)
            print(f"✅ Updated policy with {len(new_rules)} new rules (total: {len(all_rules)} rules)")
            
            # Return the policy info for consistent response format
            policy_info = self._make_request("GET", f"policies/{policy_id}")
            policy_info['rules'] = all_rules  # Add rules count for display
            return policy_info
            
        except Exception as e:
            print(f"❌ Error updating policy: {e}")
            sys.exit(1)
    
    def create_or_update_shai_hulud_policy(self, locators: List[str], policy_name: str = None, update_existing: bool = False) -> Dict:
        """Create or update Shai-Hulud block policy."""
        if not policy_name:
            policy_name = "Shai-Hulud Security Block Policy"
        
        description = f"Blocks {len(locators)} malicious packages identified in the Shai-Hulud attack. Auto-generated security policy."
        
        # Create block rules from locators
        rules = self.create_block_rules(locators)
        
        if not rules:
            print("❌ No valid rules could be created from locators")
            sys.exit(1)
        
        # Check if policy exists
        existing_policy = self.find_policy_by_name(policy_name)
        
        if existing_policy and update_existing:
            return self.update_policy(existing_policy['id'], rules)
        elif existing_policy and not update_existing:
            print(f"⚠️  Policy '{policy_name}' already exists. Use --update flag to update it.")
            print(f"Policy ID: {existing_policy['id']}")
            return existing_policy
        else:
            return self.create_policy(policy_name, description, rules)


def main():
    """Main function."""
    parser = argparse.ArgumentParser(description='Create or update FOSSA quality policy with Shai-Hulud block rules')
    parser.add_argument('--api-key', '-k', help='FOSSA API key (or set FOSSA_API_KEY env var)')
    parser.add_argument('--base-url', '-u', default='https://app.fossa.com', help='FOSSA base URL')
    parser.add_argument('--locators-file', '-f', default='all-shai-hulud-locators.txt', help='File containing locators')
    parser.add_argument('--policy-name', '-p', help='Policy name (default: "Shai-Hulud Security Block Policy")')
    parser.add_argument('--update', action='store_true', help='Update existing policy instead of creating new')
    parser.add_argument('--dry-run', action='store_true', help='Show what would be done without making changes')
    
    args = parser.parse_args()
    
    # Get API key
    api_key = args.api_key or os.getenv('FOSSA_API_KEY')
    if not api_key:
        print("❌ FOSSA API key required. Set FOSSA_API_KEY environment variable or use --api-key flag")
        sys.exit(1)
    
    # Initialize FOSSA client
    fossa = FossaPolicyManager(api_key, args.base_url)
    
    # Load locators
    locators = fossa.load_locators_from_file(args.locators_file)
    
    if args.dry_run:
        print(f"🔍 DRY RUN MODE")
        print(f"Would create/update policy with {len(locators)} block rules")
        rules = fossa.create_block_rules(locators[:5])  # Show first 5 as example
        print(f"Example rules (showing first 5):")
        for i, rule in enumerate(rules, 1):
            print(f"  {i}. {rule['title']}")
        return
    
    # Create or update policy
    try:
        result = fossa.create_or_update_shai_hulud_policy(
            locators=locators,
            policy_name=args.policy_name,
            update_existing=args.update
        )
        
        print(f"\n🎉 Success!")
        print(f"Policy ID: {result.get('id')}")
        print(f"Policy Name: {result.get('title')}")
        print(f"Rules: {len(result.get('rules', []))}")
        print(f"URL: {args.base_url}/policies/quality/{result.get('id')}")
        
    except Exception as e:
        print(f"❌ Failed to create/update policy: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()