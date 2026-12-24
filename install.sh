#!/bin/sh
# F.U.N.S. one-shot installer (Linux/macOS).
# Creates a `funs` shim in ~/.local/bin that runs this checkout's funs.py.
# Usage: ./install.sh            install
#        ./install.sh --uninstall  remove the shim
set -eu

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DEST="${FUN_INSTALL_DIR:-$HOME/.local/bin}"
SHIM="$DEST/funs"

if [ "${1:-}" = "--uninstall" ]; then
    rm -f "$SHIM"
    echo "funs: removed $SHIM"
    exit 0
fi

mkdir -p "$DEST"
cat > "$SHIM" <<EOF
#!/bin/sh
exec python3 "$DIR/funs.py" "\$@"
EOF
chmod +x "$SHIM"

echo "funs: installed -> $SHIM (runs $DIR/funs.py)"
case ":$PATH:" in
    *":$DEST:"*) ;;
    *) echo "funs: NOTE $DEST is not on your PATH. Add it, e.g.: export PATH=\"$DEST:\$PATH\"" ;;
esac
echo "funs: try it:  funs doctor   |   funs fps   |   funs web --open"
