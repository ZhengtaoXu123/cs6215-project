"""Tiny .class constant-pool reader: which library methods/fields does app code reference?

Only what spec inference needs: Methodref / InterfaceMethodref entries, converted
to Tai-e signatures "<pkg.Cls: ret name(p1,p2)>", plus how often each is
referenced and which opcode kind (static or not) is used at call sites.
"""
from __future__ import annotations

import pathlib
import struct
from collections import Counter

# constant pool tags -> payload size (bytes) for skipping
_SIZES = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4,
          15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}

_PRIM = {"B": "byte", "C": "char", "D": "double", "F": "float", "I": "int",
         "J": "long", "S": "short", "Z": "boolean", "V": "void"}


def _parse_type(desc, i):
    dims = 0
    while desc[i] == "[":
        dims += 1
        i += 1
    if desc[i] == "L":
        j = desc.index(";", i)
        t = desc[i + 1:j].replace("/", ".")
        i = j + 1
    else:
        t = _PRIM[desc[i]]
        i += 1
    return t + "[]" * dims, i


def descriptor_to_sig(cls, name, desc):
    params, i = [], 1
    while desc[i] != ")":
        t, i = _parse_type(desc, i)
        params.append(t)
    ret, _ = _parse_type(desc, i + 1)
    return f"<{cls}: {ret} {name}({','.join(params)})>", ret, params


def method_refs(class_bytes: bytes):
    """Yield (owner_class, name, descriptor) for every (Interface)Methodref."""
    if class_bytes[:4] != b"\xca\xfe\xba\xbe":
        return
    count = struct.unpack(">H", class_bytes[8:10])[0]
    pool = [None] * count
    off, idx = 10, 1
    while idx < count:
        tag = class_bytes[off]
        off += 1
        if tag == 1:
            ln = struct.unpack(">H", class_bytes[off:off + 2])[0]
            pool[idx] = (1, class_bytes[off + 2:off + 2 + ln].decode("utf-8", "replace"))
            off += 2 + ln
        else:
            size = _SIZES[tag]
            pool[idx] = (tag, class_bytes[off:off + size])
            off += size
        idx += 2 if tag in (5, 6) else 1

    def utf8(i):
        return pool[i][1]

    def cls_name(i):
        return utf8(struct.unpack(">H", pool[i][1])[0]).replace("/", ".")

    for entry in pool:
        if entry and entry[0] in (10, 11):
            ci, nti = struct.unpack(">HH", entry[1])
            ni, di = struct.unpack(">HH", pool[nti][1])
            yield cls_name(ci), utf8(ni), utf8(di)


def collect_library_apis(class_dirs, app_prefixes):
    """Counter of Tai-e signatures for referenced methods whose owner is not app code."""
    refs = Counter()
    info = {}
    for d in class_dirs:
        for f in pathlib.Path(d).rglob("*.class"):
            for owner, name, desc in method_refs(f.read_bytes()):
                if owner.startswith("[") or any(owner.startswith(p) for p in app_prefixes):
                    continue
                sig, ret, params = descriptor_to_sig(owner, name, desc)
                refs[sig] += 1
                info[sig] = {"class": owner, "name": name, "ret": ret, "params": params}
    return refs, info


# ---------------------------------------------------------------------------
# Declaring-class resolution (Tai-e matches specs on the DECLARING method:
# HttpServletRequest.getParameter is declared in ServletRequest).

ACC_STATIC = 0x0008


def parse_class(b: bytes):
    """Return dict(name, super, interfaces, methods={(name, desc): access_flags})."""
    count = struct.unpack(">H", b[8:10])[0]
    pool = [None] * count
    off, idx = 10, 1
    while idx < count:
        tag = b[off]
        off += 1
        if tag == 1:
            ln = struct.unpack(">H", b[off:off + 2])[0]
            pool[idx] = b[off + 2:off + 2 + ln].decode("utf-8", "replace")
            off += 2 + ln
        else:
            size = _SIZES[tag]
            pool[idx] = (tag, b[off:off + size])
            off += size
        idx += 2 if tag in (5, 6) else 1

    def cname(i):
        if i == 0:
            return None
        return pool[struct.unpack(">H", pool[i][1])[0]].replace("/", ".")

    access, this_i, super_i, n_if = struct.unpack(">HHHH", b[off:off + 8])
    off += 8
    ifaces = [cname(struct.unpack(">H", b[off + 2 * k:off + 2 * k + 2])[0]) for k in range(n_if)]
    off += 2 * n_if

    def skip_members(off):
        n = struct.unpack(">H", b[off:off + 2])[0]
        off += 2
        members = []
        for _ in range(n):
            acc, ni, di, na = struct.unpack(">HHHH", b[off:off + 8])
            off += 8
            for _ in range(na):
                ln = struct.unpack(">I", b[off + 2:off + 6])[0]
                off += 6 + ln
            members.append((pool[ni], pool[di], acc))
        return off, members

    off, _fields = skip_members(off)
    off, methods = skip_members(off)
    return {"name": cname(this_i), "super": cname(super_i), "interfaces": ifaces,
            "is_interface": bool(access & 0x0200),
            "methods": {(n, d): acc for n, d, acc in methods}}


class ClassPath:
    """Lazy class lookup over directories and jars (first match wins)."""

    def __init__(self, entries):
        import zipfile
        self._dirs, self._jars, self._cache = [], [], {}
        for e in entries:
            p = pathlib.Path(e)
            if p.is_dir():
                self._dirs.append(p)
            elif p.suffix == ".jar" and p.exists():
                self._jars.append(zipfile.ZipFile(p))

    def get(self, cls):
        if cls in self._cache:
            return self._cache[cls]
        rel = cls.replace(".", "/") + ".class"
        data = None
        for d in self._dirs:
            f = d / rel
            if f.exists():
                data = f.read_bytes()
                break
        if data is None:
            for z in self._jars:
                try:
                    data = z.read(rel)
                    break
                except KeyError:
                    continue
        self._cache[cls] = parse_class(data) if data else None
        return self._cache[cls]

    def resolve(self, owner, name, desc):
        """Declaring class + access flags of owner.name(desc), JVM-style lookup
        (class chain first, then superinterfaces). None if unresolvable."""
        seen = set()

        def walk(c):
            if not c or c in seen:
                return None
            seen.add(c)
            k = self.get(c)
            if k is None:
                return None
            if (name, desc) in k["methods"]:
                return c, k["methods"][(name, desc)]
            r = walk(k["super"])
            if r:
                return r
            for i in k["interfaces"]:
                r = walk(i)
                if r:
                    return r
            return None
        return walk(owner)


def collect_library_apis_resolved(class_dirs, app_prefixes, classpath):
    """Like collect_library_apis, but keyed by the DECLARING-class signature.
    Unresolvable references (class not on the analysis classpath) are dropped,
    because Tai-e cannot match specs on them either."""
    cp = ClassPath(classpath)
    refs, info, unresolved = Counter(), {}, Counter()
    for d in class_dirs:
        for f in pathlib.Path(d).rglob("*.class"):
            for owner, name, desc in method_refs(f.read_bytes()):
                if owner.startswith("[") or any(owner.startswith(p) for p in app_prefixes):
                    continue
                r = cp.resolve(owner, name, desc)
                if r is None:
                    unresolved[owner] += 1
                    continue
                decl, acc = r
                sig, ret, params = descriptor_to_sig(decl, name, desc)
                refs[sig] += 1
                info[sig] = {"class": decl, "name": name, "ret": ret, "params": params,
                             "static": bool(acc & ACC_STATIC), "referenced_as": owner}
    return refs, info, unresolved
