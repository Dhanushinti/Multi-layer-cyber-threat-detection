"""Single shared tldextract instance configured for offline use."""
import tldextract as _tld

# cache_dir=None avoids cross-process file lock issues in restricted environments.
_extractor = _tld.TLDExtract(
    cache_dir=None,
    suffix_list_urls=[],
    fallback_to_snapshot=True,
)

def extract(url: str):
    return _extractor(url)
