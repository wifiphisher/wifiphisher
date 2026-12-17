"""Tests for the OAuth login phishing scenario."""
import json
import os
import re
import shutil
import subprocess

import pytest
import tornado.template

from wifiphisher.common import constants
from wifiphisher.common.phishingpage import config_section_map

SCENARIO_DIR = os.path.join(constants.phishing_pages_dir, "oauth-login")
HTML_DIR = os.path.join(SCENARIO_DIR, "html")
CONFIG_PATH = os.path.join(SCENARIO_DIR, "config.ini")
PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
NODE = shutil.which("node")

# navigator stub, expected operating system and whether the popup is shown
DEVICES = [
    (
        "Windows desktop",
        {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                         "AppleWebKit/537.36 (KHTML, like Gecko) "
                         "Chrome/120.0 Safari/537.36",
            "platform": "Win32",
            "maxTouchPoints": 0,
        },
        "Windows",
        True,
    ),
    (
        "macOS desktop",
        {
            "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                         "AppleWebKit/605.1.15 (KHTML, like Gecko) "
                         "Version/17.0 Safari/605.1.15",
            "platform": "MacIntel",
            "maxTouchPoints": 0,
        },
        "macOS",
        True,
    ),
    (
        "Linux desktop",
        {
            "userAgent": "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) "
                         "Gecko/20100101 Firefox/120.0",
            "platform": "Linux x86_64",
            "maxTouchPoints": 0,
        },
        "Linux",
        False,
    ),
    (
        "Android phone",
        {
            "userAgent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) "
                         "AppleWebKit/537.36 (KHTML, like Gecko) "
                         "Chrome/120.0 Mobile Safari/537.36",
            "platform": "Linux armv8l",
            "maxTouchPoints": 5,
        },
        "Android",
        False,
    ),
    (
        "iPhone",
        {
            "userAgent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like "
                         "Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
                         "Version/17.0 Mobile/15E148 Safari/604.1",
            "platform": "iPhone",
            "maxTouchPoints": 5,
        },
        "iOS",
        False,
    ),
    (
        "iPad in desktop mode",
        {
            "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                         "AppleWebKit/605.1.15 (KHTML, like Gecko) "
                         "Version/17.0 Safari/605.1.15",
            "platform": "MacIntel",
            "maxTouchPoints": 5,
        },
        "iOS",
        False,
    ),
    (
        "Windows Phone",
        {
            "userAgent": "Mozilla/5.0 (Windows Phone 10.0; Android 6.0.1; "
                         "Microsoft; Lumia 950) AppleWebKit/537.36 "
                         "(KHTML, like Gecko) Chrome/52.0 Mobile "
                         "Safari/537.36 Edge/15.0",
            "platform": "Win32",
            "maxTouchPoints": 5,
        },
        "Windows Phone",
        False,
    ),
    (
        "Chrome OS",
        {
            "userAgent": "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) "
                         "AppleWebKit/537.36 (KHTML, like Gecko) "
                         "Chrome/120.0 Safari/537.36",
            "platform": "Linux x86_64",
            "maxTouchPoints": 0,
        },
        "Chrome OS",
        False,
    ),
]

NODE_HARNESS = """
const fs = require('fs');
const vm = require('vm');

const source = fs.readFileSync(process.argv[2], 'utf8');
const devices = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));

const results = devices.map((device) => {
  const sandbox = {navigator: device.navigator};
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox);
  return {
    name: device.name,
    os: sandbox.getOperatingSystem(),
    popup: sandbox.supportsPopup(),
  };
});

console.log(JSON.stringify(results));
"""


@pytest.fixture(scope="module")
def context():
    return config_section_map(CONFIG_PATH, "context")


def test_pages_render_with_shipped_config(context):
    for page in ("index.html", "login.html", "fail.html"):
        with open(os.path.join(HTML_DIR, page), encoding="utf-8") as page_file:
            tornado.template.Template(page_file.read()).generate(**context)


def test_all_placeholders_have_config_values(context):
    for root, _, files in os.walk(HTML_DIR):
        for filename in files:
            if not filename.endswith((".html", ".js")):
                continue
            path = os.path.join(root, filename)
            with open(path, encoding="utf-8") as page_file:
                used = set(PLACEHOLDER.findall(page_file.read()))
            missing = used - set(context)
            assert not missing, "{} uses undefined placeholders: {}".format(
                filename, sorted(missing))


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_popup_only_supported_on_desktop_oses(tmp_path):
    platform_js = os.path.join(HTML_DIR, "static", "js", "platform.js")
    harness = tmp_path / "harness.js"
    devices = tmp_path / "devices.json"
    harness.write_text(NODE_HARNESS, encoding="utf-8")
    devices.write_text(json.dumps([
        {"name": name, "navigator": navigator}
        for name, navigator, _, _ in DEVICES
    ]), encoding="utf-8")

    output = subprocess.check_output(
        [NODE, str(harness), platform_js, str(devices)], text=True)
    results = json.loads(output)

    expected = [
        {"name": name, "os": operating_system, "popup": popup}
        for name, _, operating_system, popup in DEVICES
    ]
    assert results == expected
