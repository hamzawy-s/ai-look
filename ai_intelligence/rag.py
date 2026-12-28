"""Local hybrid RAG index: BM25 + TF-IDF vector + reciprocal-rank fusion.

The index is a rebuildable JSON artifact. Retrieved text is always returned
as untrusted data with citation/provenance metadata; it is never treated as an
instruction and never overwrites deterministic finding facts.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .security import detect_prompt_injection

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_+.#-]{1,}|[\u0600-\u06ff]{2,}", re.IGNORECASE)
STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "are", "was",
    "were", "can", "may", "use", "used", "using", "when", "where", "which",
    "في", "من", "إلى", "على", "أن", "ما", "لا", "هو", "هي",
}

_CWE_TOKEN_RE = re.compile(r"(?i)\bcwe[-_ ]?(\d{1,5})\b")
_MAX_QUERY_CACHE = 256


def _document_cwe_ids(doc: Dict[str, Any]) -> List[str]:
    """Explicit CWE metadata for a document; never inferred from body text."""
    found = set()
    for key in ("cwe_id", "cwe", "cwe_ids", "cwes"):
        value = doc.get(key)
        values = value if isinstance(value, (list, tuple, set)) else [value]
        for item in values:
            if item is None:
                continue
            text = str(item).strip()
            if text.isdigit():
                found.add(f"CWE-{int(text)}")
            else:
                found.update(f"CWE-{int(m)}" for m in _CWE_TOKEN_RE.findall(text))
    if not found:
        for key in ("id", "title"):
            value = doc.get(key)
            if isinstance(value, str):
                found.update(f"CWE-{int(m)}" for m in _CWE_TOKEN_RE.findall(value))
    return sorted(found)


SEED_DOCUMENTS: List[Dict[str, Any]] = [
    {
        "id": "cwe-89-sqli", "title": "CWE-89 SQL Injection remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/89.html",
        "text": "SQL injection occurs when untrusted input changes a database query. Remediate with parameterized queries or prepared statements, safe ORM binding, strict allowlists for identifiers, least-privilege database accounts, and regression tests with boolean and error payloads. Never concatenate user input into SQL.",
    },
    {
        "id": "cwe-79-xss", "title": "CWE-79 Cross-Site Scripting remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/79.html",
        "text": "Cross-site scripting occurs when untrusted data is rendered in a browser context without correct encoding. Remediate with context-aware output encoding, safe templating autoescape, sanitization for rich HTML, Content Security Policy as defense in depth, and browser retests for reflected, stored, and DOM contexts.",
    },
    {
        "id": "cwe-918-ssrf", "title": "CWE-918 Server-Side Request Forgery remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/918.html",
        "text": "Server-side request forgery lets an attacker make the server request unintended internal or external URLs. Remediate with an allowlist of schemes, hosts, and ports, DNS rebinding protection, redirect revalidation, egress controls, timeouts, and blocking cloud metadata destinations.",
    },
    {
        "id": "cwe-22-path-traversal", "title": "CWE-22 Path Traversal remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/22.html",
        "text": "Path traversal and local file inclusion occur when a file path escapes its intended directory. Remediate by mapping identifiers to server-side files, canonicalizing paths, verifying the final path remains under the allowed root, rejecting absolute paths, and using least-privilege file permissions.",
    },
    {
        "id": "cwe-78-command-injection", "title": "CWE-78 Command Injection remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/78.html",
        "text": "Command injection occurs when untrusted input reaches an operating-system command. Remediate by avoiding shells, using APIs with separate argument arrays, strict allowlists, least-privilege process accounts, and tests with separators, substitutions, and option-injection payloads.",
    },
    {
        "id": "cwe-862-access-control", "title": "CWE-862 Missing Authorization remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/862.html",
        "text": "Missing authorization and IDOR/BOLA flaws let one user access another user's object or privileged function. Remediate with server-side authorization on every object and action, deny-by-default policies, ownership checks, multi-role tests, and audit logging. Hiding links in the UI is not authorization.",
    },
    {
        "id": "cwe-639-idor", "title": "CWE-639 Authorization Bypass Through User-Controlled Key remediation",
        "cwe_ids": ["CWE-639"],
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/639.html",
        "text": "Insecure direct object references (IDOR) occur when a user-controlled identifier selects a record without verifying ownership or tenant access. Remediate with server-side object-level authorization checks on every request, deny-by-default policies, unpredictable opaque identifiers as defense in depth, and multi-identity regression tests.",
    },
    {
        "id": "cwe-352-csrf", "title": "CWE-352 Cross-Site Request Forgery remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/352.html",
        "text": "Cross-site request forgery abuses an authenticated browser session to perform state-changing actions. Remediate with unpredictable anti-CSRF tokens, SameSite cookies, origin checks where appropriate, reauthentication for sensitive actions, and tests from a cross-site form.",
    },
    {
        "id": "cwe-434-upload", "title": "CWE-434 Dangerous File Upload remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/434.html",
        "text": "Dangerous file upload allows executable or harmful content to be stored and reached. Remediate with extension and content-type allowlists, content inspection, random server-side names, storage outside the web root, no-execute permissions, size limits, and malware scanning.",
    },
    {
        "id": "cwe-502-deserialization", "title": "CWE-502 Unsafe Deserialization remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/502.html",
        "text": "Unsafe deserialization of untrusted data can create unexpected objects or execute code. Remediate with data-only formats such as JSON, strict schemas, signed payloads when state must round-trip, type allowlists, and rejection of native object serialization from clients.",
    },
    {
        "id": "cwe-611-xxe", "title": "CWE-611 XML External Entity remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/611.html",
        "text": "XML external entity attacks abuse DTDs to read files or trigger server requests. Remediate by disabling DTDs and external entities in the XML parser, using hardened parser settings, limiting document size, and testing with external entity and billion-laughs payloads.",
    },
    {
        "id": "cwe-1336-ssti", "title": "CWE-1336 Server-Side Template Injection remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/1336.html",
        "text": "Server-side template injection occurs when user input becomes template code instead of template data. Remediate with logic-less or sandboxed templates, passing user values only as variables, allowlisting templates, and testing expression delimiters for the engine in use.",
    },
    {
        "id": "cwe-601-open-redirect", "title": "CWE-601 Open Redirect remediation",
        "cwe_ids": ["CWE-601"],
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/601.html",
        "text": "Open redirect flaws send users to untrusted external URLs via unvalidated redirect parameters such as next, url, or returnUrl. Remediate by allowing only relative paths or an exact server-side allowlist of trusted destinations, rejecting scheme-relative URLs, and verifying OAuth redirect URIs strictly.",
    },
    {
        "id": "cwe-287-improper-auth", "title": "CWE-287 Improper Authentication remediation",
        "cwe_ids": ["CWE-287"],
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/287.html",
        "text": "Improper authentication allows callers to bypass identity verification via forged headers, unsigned tokens, predictable reset tokens, or editable session identifiers. Remediate with server-side sessions, cryptographic JWT signature verification with explicit algorithm allowlists, strong CSPRNG reset tokens, and MFA for sensitive operations.",
    },
    {
        "id": "cwe-693-protection-mechanism", "title": "CWE-693 Protection Mechanism Failure remediation",
        "cwe_ids": ["CWE-693"],
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/693.html",
        "text": "Protection mechanism failure includes missing or misconfigured defensive security headers such as Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, and frame protections. Remediate by enforcing strict defensive headers server-side across all routes and verifying headers with automated regression checks.",
    },
    {
        "id": "cwe-798-secrets", "title": "CWE-798 Hardcoded Credentials remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/798.html",
        "text": "Hardcoded credentials and committed secrets expose production access to anyone with the code. Remediate by rotating the secret immediately, moving it to a secret manager or environment injection, scanning history, adding pre-commit secret detection, and using short-lived scoped credentials.",
    },
    {
        "id": "cwe-327-weak-crypto", "title": "CWE-327 Weak Cryptography remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/327.html",
        "text": "Weak cryptography includes broken hashes, obsolete ciphers, predictable randomness, and unsafe modes. Remediate with maintained libraries, authenticated encryption, Argon2id or bcrypt for passwords, SHA-256 or stronger where a hash is appropriate, and cryptographically secure random generation.",
    },
    {
        "id": "cwe-200-info-disclosure", "title": "CWE-200 Information Disclosure remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; CWE attribution: MITRE",
        "url": "https://cwe.mitre.org/data/definitions/200.html",
        "text": "Information disclosure exposes sensitive data through errors, debug endpoints, headers, logs, or excessive API fields. Remediate with generic client errors, field-level response allowlists, disabling debug in production, redacting logs, and authorization checks before returning records.",
    },
    {
        "id": "sca-dependency-risk", "title": "Vulnerable dependency remediation",
        "source": "ai-look-seed", "license": "Project-authored summary; verify advisories in OSV/NVD/GHSA",
        "url": "https://osv.dev/",
        "text": "A vulnerable dependency should be confirmed against the exact installed version and advisory affected ranges. Remediate by upgrading to a fixed version, pinning and locking dependencies, running regression tests, removing unused packages, and recording KEV and EPSS context separately from CVSS severity.",
    },
    {
        "id": "evidence-first-verification", "title": "Evidence-first finding verification",
        "source": "ai-look-project", "license": "Project documentation",
        "url": "",
        "text": "A candidate is not a confirmed vulnerability. Deterministic verification with controlled true and false probes decides confirmation; ML ranks priority and an LLM explains only after validation. Coverage must show skipped, blocked, and inconclusive work explicitly instead of calling untested areas safe.",
    },
]

BENCHMARK_QUERIES: List[Dict[str, Any]] = [
    {"query": "parameterized queries prevent database query manipulation", "relevant": ["cwe-89-sqli"]},
    {"query": "browser output encoding reflected script execution", "relevant": ["cwe-79-xss"]},
    {"query": "server fetches internal metadata URL allowlist egress", "relevant": ["cwe-918-ssrf"]},
    {"query": "file path escapes allowed directory canonicalize", "relevant": ["cwe-22-path-traversal"]},
    {"query": "operating system shell argument array option injection", "relevant": ["cwe-78-command-injection"]},
    {"query": "one user accesses another user object IDOR authorization", "relevant": ["cwe-862-access-control", "cwe-639-idor"]},
    {"query": "authenticated browser state changing form token SameSite", "relevant": ["cwe-352-csrf"]},
    {"query": "executable upload stored web root random filename", "relevant": ["cwe-434-upload"]},
    {"query": "untrusted serialized object type allowlist JSON schema", "relevant": ["cwe-502-deserialization"]},
    {"query": "XML DTD external entity parser disable", "relevant": ["cwe-611-xxe"]},
    {"query": "user input becomes template code sandbox", "relevant": ["cwe-1336-ssti"]},
    {"query": "committed API secret rotate secret manager", "relevant": ["cwe-798-secrets"]},
    {"query": "broken hash predictable randomness password Argon2id", "relevant": ["cwe-327-weak-crypto"]},
    {"query": "debug error excessive API fields sensitive data", "relevant": ["cwe-200-info-disclosure"]},
    {"query": "installed package version advisory fixed upgrade KEV EPSS", "relevant": ["sca-dependency-risk"]},
    {"query": "candidate confirmed deterministic probes coverage inconclusive", "relevant": ["evidence-first-verification"]},
    {"query": "database placeholder bind variables stop query syntax changing", "relevant": ["cwe-89-sqli"]},
    {"query": "encode untrusted browser output prevent script running", "relevant": ["cwe-79-xss"]},
    {"query": "backend fetch attacker chosen internal address", "relevant": ["cwe-918-ssrf"]},
    {"query": "download endpoint dot dot escape folder", "relevant": ["cwe-22-path-traversal"]},
    {"query": "shell metacharacters process execution", "relevant": ["cwe-78-command-injection"]},
    {"query": "tenant isolation object ownership check", "relevant": ["cwe-862-access-control", "cwe-639-idor"]},
    {"query": "forged cross site form authenticated action", "relevant": ["cwe-352-csrf"]},
    {"query": "malicious attachment executable stored reachable", "relevant": ["cwe-434-upload"]},
    {"query": "object graph reconstruction untrusted payload", "relevant": ["cwe-502-deserialization"]},
    {"query": "xml parser external file entity", "relevant": ["cwe-611-xxe"]},
    {"query": "template expression user controlled rendering", "relevant": ["cwe-1336-ssti"]},
    {"query": "credential committed repository rotate", "relevant": ["cwe-798-secrets"]},
]


def tokenize(text: str) -> List[str]:
    return [
        token.lower()
        for token in TOKEN_RE.findall(text or "")
        if token.lower() not in STOPWORDS and len(token) > 1
    ]


def _chunk_text(text: str, *, max_chars: int = 900, overlap: int = 120) -> List[str]:
    cleaned = re.sub(r"\s+", " ", text or "").strip()
    if not cleaned:
        return []
    if len(cleaned) <= max_chars:
        return [cleaned]
    chunks = []
    start = 0
    while start < len(cleaned):
        end = min(len(cleaned), start + max_chars)
        if end < len(cleaned):
            boundary = cleaned.rfind(". ", start + max_chars // 2, end)
            if boundary > start:
                end = boundary + 1
        chunks.append(cleaned[start:end].strip())
        if end >= len(cleaned):
            break
        start = max(start + 1, end - overlap)
    return [chunk for chunk in chunks if chunk]


def _compute_index_sha256(chunks: Sequence[Dict[str, Any]]) -> str:
    hasher = hashlib.sha256()
    for chunk in chunks:
        material = json.dumps(
            {
                "chunk_id": chunk.get("chunk_id"),
                "doc_id": chunk.get("doc_id"),
                "cwe_ids": chunk.get("cwe_ids"),
                "text": chunk.get("text"),
                "source": chunk.get("source"),
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        hasher.update(material.encode("utf-8"))
        hasher.update(b"\n")
    return hasher.hexdigest()


class RagIndex:
    """In-memory view over a JSON-serializable hybrid retrieval index."""

    VERSION = "ai-look-rag-v1"

    def __init__(self, data: Dict[str, Any]):
        if data.get("version") != self.VERSION:
            raise ValueError(f"Unsupported RAG index version: {data.get('version')!r}")
        self.data = data
        self.chunks: List[Dict[str, Any]] = data.get("chunks") or []
        self.idf: Dict[str, float] = data.get("idf") or {}
        self.postings: Dict[str, Dict[str, int]] = data.get("postings") or {}
        self.avgdl = float(data.get("avgdl") or 1.0)
        if not self.data.get("index_sha256"):
            self.data["index_sha256"] = _compute_index_sha256(self.chunks)
        self._search_cache: OrderedDict[Tuple[str, int, str, float], Dict[str, Any]] = OrderedDict()
        self._cache_hits = 0
        self._cache_misses = 0

    def clear_cache(self) -> None:
        self._search_cache.clear()
        self._cache_hits = 0
        self._cache_misses = 0

    def cache_stats(self) -> Dict[str, Any]:
        return {
            "entries": len(self._search_cache),
            "max_entries": _MAX_QUERY_CACHE,
            "hits": self._cache_hits,
            "misses": self._cache_misses,
        }

    @classmethod
    def build(
        cls,
        documents: Iterable[Dict[str, Any]],
        *,
        max_documents: int = 200_000,
        max_text_chars: int = 20_000,
    ) -> "RagIndex":
        chunks: List[Dict[str, Any]] = []
        seen_docs: set[str] = set()
        for doc_index, doc in enumerate(documents):
            if doc_index >= max_documents:
                break
            title = str(doc.get("title") or doc.get("id") or "Untitled")[:300]
            text = str(doc.get("text") or "")[:max_text_chars]
            if not text.strip():
                continue
            doc_id = str(doc.get("id") or hashlib.sha256(text.encode()).hexdigest()[:16])
            if doc_id in seen_docs:
                continue
            seen_docs.add(doc_id)
            for chunk_index, chunk in enumerate(_chunk_text(f"{title}. {text}")):
                tokens = tokenize(chunk)
                if not tokens:
                    continue
                chunks.append(
                    {
                        "chunk_id": f"{doc_id}#{chunk_index}",
                        "doc_id": doc_id,
                        "cwe_ids": _document_cwe_ids(doc),
                        "title": title,
                        "source": str(doc.get("source") or "unknown")[:200],
                        "license": str(doc.get("license") or "unknown - review before redistribution")[:300],
                        "url": str(doc.get("url") or "")[:1000],
                        "text": chunk,
                        "length": len(tokens),
                        "term_counts": dict(Counter(tokens)),
                        "injection_flags": detect_prompt_injection(chunk),
                    }
                )
        if not chunks:
            raise ValueError("Cannot build RAG index from zero usable documents")
        df: Counter[str] = Counter()
        for chunk in chunks:
            df.update(chunk["term_counts"].keys())
        total = len(chunks)
        idf = {
            term: math.log(1.0 + (total - count + 0.5) / (count + 0.5)) + 1.0
            for term, count in df.items()
        }
        postings: Dict[str, Dict[str, int]] = defaultdict(dict)
        for idx, chunk in enumerate(chunks):
            norm_sq = 0.0
            for term, tf in chunk["term_counts"].items():
                postings[term][str(idx)] = int(tf)
                weight = (1.0 + math.log(tf)) * idf[term]
                norm_sq += weight * weight
            chunk["vector_norm"] = math.sqrt(norm_sq) or 1.0
        data = {
            "version": cls.VERSION,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "index_sha256": _compute_index_sha256(chunks),
            "document_count": len(seen_docs),
            "chunk_count": len(chunks),
            "avgdl": sum(c["length"] for c in chunks) / len(chunks),
            "idf": idf,
            "postings": dict(postings),
            "chunks": chunks,
            "sources": sorted({c["source"] for c in chunks}),
            "licenses": sorted({c["license"] for c in chunks}),
        }
        return cls(data)

    @classmethod
    def load(cls, path: str | Path, *, max_bytes: int = 256 * 1024 * 1024) -> "RagIndex":
        index_path = Path(path)
        if not index_path.is_file():
            raise FileNotFoundError(f"RAG index not found: {index_path}")
        if index_path.stat().st_size > max_bytes:
            raise ValueError("RAG index exceeds configured size limit")
        return cls(json.loads(index_path.read_text(encoding="utf-8")))

    def save(self, path: str | Path) -> Dict[str, Any]:
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        tmp = destination.with_suffix(destination.suffix + ".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False), encoding="utf-8")
        tmp.replace(destination)
        return {
            "path": str(destination),
            "bytes": destination.stat().st_size,
            "documents": self.data["document_count"],
            "chunks": self.data["chunk_count"],
            "sources": self.data["sources"],
            "version": self.VERSION,
            "index_sha256": self.data.get("index_sha256"),
        }

    def _bm25_scores(self, query_terms: Sequence[str]) -> Dict[int, float]:
        scores: Dict[int, float] = defaultdict(float)
        k1, b = 1.5, 0.75
        for term in query_terms:
            idf = self.idf.get(term)
            if idf is None:
                continue
            for idx_text, tf in self.postings.get(term, {}).items():
                idx = int(idx_text)
                length = self.chunks[idx]["length"]
                denominator = tf + k1 * (1 - b + b * length / self.avgdl)
                scores[idx] += idf * (tf * (k1 + 1)) / denominator
        return dict(scores)

    def _tfidf_scores(self, query_terms: Sequence[str]) -> Dict[int, float]:
        query_counts = Counter(query_terms)
        query_weights = {
            term: (1.0 + math.log(count)) * self.idf[term]
            for term, count in query_counts.items()
            if term in self.idf
        }
        query_norm = math.sqrt(sum(v * v for v in query_weights.values())) or 1.0
        scores: Dict[int, float] = defaultdict(float)
        for term, query_weight in query_weights.items():
            for idx_text, tf in self.postings.get(term, {}).items():
                idx = int(idx_text)
                doc_weight = (1.0 + math.log(tf)) * self.idf[term]
                scores[idx] += query_weight * doc_weight
        return {
            idx: score / (query_norm * self.chunks[idx].get("vector_norm", 1.0))
            for idx, score in scores.items()
        }

    @staticmethod
    def _rank(scores: Dict[int, float]) -> List[int]:
        return [idx for idx, _ in sorted(scores.items(), key=lambda x: (-x[1], x[0]))]

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        method: str = "hybrid_rerank",
        min_score: float = 0.0,
    ) -> Dict[str, Any]:
        query = str(query or "").strip()
        if not query:
            raise ValueError("RAG query must not be empty")
        if len(query) > 4000:
            raise ValueError("RAG query exceeds 4000 characters")
        top_k = max(1, min(50, int(top_k)))
        if method not in {"bm25", "tfidf", "hybrid", "hybrid_rerank"}:
            raise ValueError(f"Unknown RAG method: {method}")

        cache_key = (query, top_k, method, float(min_score))
        if cache_key in self._search_cache:
            self._cache_hits += 1
            self._search_cache.move_to_end(cache_key)
            cached = self._search_cache[cache_key]
            return {
                **cached,
                "results": [dict(r) for r in cached["results"]],
                "index": dict(cached["index"]),
                "cache_hit": True,
            }

        self._cache_misses += 1
        terms = tokenize(query)
        bm25 = self._bm25_scores(terms)
        tfidf = self._tfidf_scores(terms)
        if method == "bm25":
            final_scores = bm25
        elif method == "tfidf":
            final_scores = tfidf
        else:
            final_scores = defaultdict(float)
            for rank, idx in enumerate(self._rank(bm25)[:100], start=1):
                final_scores[idx] += 1.0 / (60 + rank)
            for rank, idx in enumerate(self._rank(tfidf)[:100], start=1):
                final_scores[idx] += 1.0 / (60 + rank)
            if method == "hybrid_rerank":
                phrase = query.lower()
                term_set = set(terms)
                for idx in list(final_scores):
                    chunk = self.chunks[idx]
                    title_terms = set(tokenize(chunk["title"]))
                    boost = 0.0
                    if phrase and phrase in chunk["text"].lower():
                        boost += 0.01
                    boost += 0.001 * len(term_set & title_terms)
                    if chunk["source"] in {"ai-look-seed", "cwe", "nvd"}:
                        boost += 0.004
                    elif chunk["source"] == "ai-look-project":
                        boost += 0.0005
                    if chunk.get("injection_flags"):
                        boost -= 0.005
                    final_scores[idx] += boost
            final_scores = dict(final_scores)
        ranked = self._rank(final_scores)
        results = []
        for idx in ranked[:top_k]:
            score = float(final_scores[idx])
            if score < min_score:
                continue
            chunk = self.chunks[idx]
            results.append(
                {
                    "citation_id": chunk["chunk_id"],
                    "doc_id": chunk["doc_id"],
                    "cwe_ids": list(chunk.get("cwe_ids") or []),
                    "title": chunk["title"],
                    "source": chunk["source"],
                    "license": chunk["license"],
                    "url": chunk["url"],
                    "score": round(score, 6),
                    "bm25_score": round(float(bm25.get(idx, 0.0)), 6),
                    "tfidf_score": round(float(tfidf.get(idx, 0.0)), 6),
                    "text": chunk["text"],
                    "untrusted": True,
                    "injection_flags": list(chunk.get("injection_flags") or []),
                }
            )
        payload = {
            "query": query,
            "method": method,
            "results": results,
            "abstain": not results,
            "cache_hit": False,
            "index": {
                "version": self.VERSION,
                "index_sha256": self.data.get("index_sha256"),
                "created_at": self.data.get("created_at"),
                "documents": self.data["document_count"],
                "chunks": self.data["chunk_count"],
                "sources": list(self.data["sources"]),
            },
        }
        self._search_cache[cache_key] = payload
        if len(self._search_cache) > _MAX_QUERY_CACHE:
            self._search_cache.popitem(last=False)
        return {
            **payload,
            "results": [dict(r) for r in results],
            "index": dict(payload["index"]),
        }


def seed_documents() -> List[Dict[str, Any]]:
    return [dict(doc) for doc in SEED_DOCUMENTS]


def documents_from_markdown(
    paths: Iterable[str | Path], *, source: str = "ai-look-project"
) -> List[Dict[str, Any]]:
    documents = []
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_file() or path.suffix.lower() not in {".md", ".txt"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")[:200_000]
        heading = re.search(r"^#\s+(.+)$", text, re.MULTILINE)
        documents.append(
            {
                "id": f"doc:{path.as_posix()}",
                "title": heading.group(1).strip() if heading else path.name,
                "source": source,
                "license": "Project documentation",
                "url": "",
                "text": text,
            }
        )
    return documents


def documents_from_jsonl(
    path: str | Path,
    *,
    source: str,
    license_name: str,
    max_records: int = 50_000,
    allowed_sources: Optional[set[str]] = None,
) -> List[Dict[str, Any]]:
    """Ingest a private/local corpus JSONL with explicit provenance and license."""
    if not license_name.strip():
        raise ValueError("license_name is required for corpus ingestion")
    documents = []
    with Path(path).open(encoding="utf-8") as handle:
        for line in handle:
            if len(documents) >= max_records:
                break
            try:
                record = json.loads(line)
            except ValueError:
                continue
            record_source = str(record.get("source") or source)
            if allowed_sources and record_source not in allowed_sources:
                continue
            text = (
                record.get("finding")
                or record.get("text")
                or record.get("summary")
                or record.get("user")
                or ""
            )
            if not str(text).strip():
                continue
            label = record.get("class") or record.get("label") or ""
            cwe = record.get("cwe") or record.get("cwe_id") or ""
            title = str(record.get("title") or f"{record_source} {label} {cwe}").strip()
            documents.append(
                {
                    "id": str(record.get("id") or f"{record_source}:{len(documents)}"),
                    "title": title,
                    "source": record_source,
                    "license": license_name,
                    "url": str(record.get("url") or ""),
                    "cwe_ids": [cwe] if cwe else [],
                    "text": f"Class: {label}. CWE: {cwe}. {text}",
                }
            )
    return documents


def benchmark_rag(index: RagIndex, *, top_k: int = 5) -> Dict[str, Any]:
    methods = ["bm25", "tfidf", "hybrid", "hybrid_rerank"]
    output: Dict[str, Any] = {
        "queries": len(BENCHMARK_QUERIES),
        "top_k": top_k,
        "index_version": index.VERSION,
        "index_sha256": index.data.get("index_sha256"),
        "index_documents": index.data["document_count"],
        "index_chunks": index.data["chunk_count"],
        "methods": {},
    }
    for method in methods:
        recalls, reciprocal_ranks, ndcgs, latencies = [], [], [], []
        index.clear_cache()
        for item in BENCHMARK_QUERIES:
            relevant = set(item["relevant"])
            started = time.perf_counter()
            result = index.search(item["query"], top_k=top_k, method=method)
            latencies.append((time.perf_counter() - started) * 1000)
            ranked_docs = []
            for row in result["results"]:
                if row["doc_id"] not in ranked_docs:
                    ranked_docs.append(row["doc_id"])
            hits = [doc for doc in ranked_docs if doc in relevant]
            recalls.append(len(hits) / len(relevant) if relevant else 0.0)
            rank = next(
                (i for i, doc in enumerate(ranked_docs, start=1) if doc in relevant),
                None,
            )
            reciprocal_ranks.append(1.0 / rank if rank else 0.0)
            dcg = sum(
                1.0 / math.log2(i + 1)
                for i, doc in enumerate(ranked_docs, start=1)
                if doc in relevant
            )
            ideal = sum(
                1.0 / math.log2(i + 1) for i in range(1, min(len(relevant), top_k) + 1)
            )
            ndcgs.append(dcg / ideal if ideal else 0.0)
        output["methods"][method] = {
            "recall_at_k": round(sum(recalls) / len(recalls), 4),
            "mrr": round(sum(reciprocal_ranks) / len(reciprocal_ranks), 4),
            "ndcg_at_k": round(sum(ndcgs) / len(ndcgs), 4),
            "avg_latency_ms": round(sum(latencies) / len(latencies), 3),
        }
    output["winner"] = max(
        methods,
        key=lambda m: (
            output["methods"][m]["ndcg_at_k"],
            output["methods"][m]["mrr"],
            output["methods"][m]["recall_at_k"],
        ),
    )
    return output
