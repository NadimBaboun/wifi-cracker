from wifibrutecrack.offline import run_offline


def _check_online_available():
    """Try to import online mode; return (available, error_message)."""
    try:
        from wifibrutecrack.online import run_online  # noqa: F401
        return True, ""
    except ImportError as e:
        msg = str(e)
        if "comtypes" in msg:
            return False, "Missing dependency: pip install comtypes"
        elif "pywifi" in msg:
            return False, "pywifi not installed: pip install pywifi comtypes"
        else:
            return False, "Import failed: %s (try: pip install pywifi comtypes)" % msg

def main():
    has_online, online_err = _check_online_available()

    print("=" * 50)
    print("  WifiBruteCrack")
    print("=" * 50)
    print()
    print("Select mode:")
    if has_online:
        print("  1) Online  - Brute-force nearby WiFi networks (~1 pw/sec)")
    else:
        print("  1) Online  - [unavailable: %s]" % online_err)
    print("  2) Offline - Crack from capture file (hundreds of pw/sec)")
    print()

    while True:
        choice = input("Enter 1 or 2: ").strip()
        if choice == '1':
            if not has_online:
                print("Online mode unavailable: %s" % online_err)
                continue
            from wifibrutecrack.online import run_online
            run_online()
            break
        elif choice == '2':
            run_offline()
            break
        else:
            print("Invalid choice.")

if __name__ == '__main__':
    main()