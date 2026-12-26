"""Pure-Python self-contained implementations of all 506 CyberChef operations."""
import json

from .core import META, REGISTRY, default_args, normalize_args

_LOADED = False


def load_all_ops():
    global _LOADED
    if _LOADED:
        return REGISTRY
    from . import (  # noqa: F401
        compression,
        crypto_ciphers,
        crypto_classical_kdf,
        crypto_machines,
        crypto_modern,
        data_format,
        extractors_codetidy,
        forensics_multimedia_other_flow,
        hashing,
        networking,
        public_key,
        utils_math_datetime_lang,
    )
    _LOADED = True
    return REGISTRY


def run_op(op_name, data, args=None):
    load_all_ops()
    fn = REGISTRY.get(op_name)
    if fn is None:
        raise KeyError(f"Unknown CyberChef operation: {op_name}")
    norm = normalize_args(op_name, args)
    res = fn(data, norm)
    if isinstance(res, (bytes, bytearray)):
        try:
            return bytes(res).decode("utf-8")
        except UnicodeDecodeError:
            return bytes(res).decode("latin-1")
    return "" if res is None else str(res)


def run_recipe(data, recipe):
    """
    Execute a pipeline of CyberChef operations.
    `recipe` can be:
      - list of dicts: [{"op": "From Base64", "args": [...]}, ...]
      - pipe-separated string: "To Base64 | ROT13" or JSON array string
    """
    load_all_ops()
    if isinstance(recipe, str):
        s = recipe.strip()
        if not s:
            return data
        if s.startswith("["):
            steps = json.loads(s)
        else:
            steps = []
            for part in s.split("|"):
                part = part.strip()
                if not part:
                    continue
                if "(" in part and part.endswith(")"):
                    op_part, arg_str = part.split("(", 1)
                    raw_args = [x.strip() for x in arg_str[:-1].split(",")] if arg_str[:-1].strip() else []
                    steps.append({"op": op_part.strip(), "args": raw_args})
                else:
                    steps.append({"op": part, "args": None})
    else:
        steps = list(recipe)

    from .forensics_multimedia_other_flow import bake_recipe
    return bake_recipe(data, steps)
