from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote, urlparse

from selectolax.parser import HTMLParser

from .config import DarkwebSettings
from .errors import CollectorError
from .fetcher import TorFetcher
from .models import SearchEngine, SearchResult

# Built-in onion search engines, ported from the archived "robin" tool.
# Each URL template must contain a {query} placeholder.
DEFAULT_SEARCH_ENGINES = [
    SearchEngine(name="Ahmia", url="http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q={query}"),
    SearchEngine(name="OnionLand", url="http://3bbad7fauom4d6sgppalyqddsqbf5u5p56b5k5uk2zxsy3d6ey2jobad.onion/search?q={query}"),
    SearchEngine(name="Torgle", url="http://iy3544gmoeclh5de6gez2256v6pjh4omhpqdh2wpeeppjtvqmjhkfwad.onion/torgle/?query={query}"),
    SearchEngine(name="Amnesia", url="http://amnesia7u5odx5xbwtpnqk3edybgud5bmiagu75bnqx2crntw5kry7ad.onion/search?query={query}"),
    SearchEngine(name="Kaizer", url="http://kaizerwfvp5gxu6cppibp7jhcqptavq3iqef66wbxenh6a2fklibdvid.onion/search?q={query}"),
    SearchEngine(name="Anima", url="http://anima4ffe27xmakwnseih3ic2y7y3l6e7fucwk4oerdn4odf7k74tbid.onion/search?q={query}"),
    SearchEngine(name="Tornado", url="http://tornadoxn3viscgz647shlysdy7ea5zqzwda7hierekeuokh5eh5b3qd.onion/search?q={query}"),
    SearchEngine(name="TorNet", url="http://tornetupfu7gcgidt33ftnungxzyfq2pygui5qdoyss34xbgx2qruzid.onion/search?q={query}"),
    SearchEngine(name="Torland", url="http://torlbmqwtudkorme6prgfpmsnile7ug2zm4u3ejpcncxuhpu4k2j4kyd.onion/index.php?a=search&q={query}"),
    SearchEngine(name="Find Tor", url="http://findtorroveq5wdnipkaojfpqulxnkhblymc7aramjzajcvpptd4rjqd.onion/search?q={query}"),
    SearchEngine(name="Excavator", url="http://2fd6cemt4gmccflhm6imvdfvli3nf7zn6rfrwpsy7uhxrgbypvwf5fad.onion/search?query={query}"),
    SearchEngine(name="Onionway", url="http://oniwayzz74cv2puhsgx4dpjwieww4wdphsydqvf5q7eyz4myjvyw26ad.onion/search.php?s={query}"),
    SearchEngine(name="Tor66", url="http://tor66sewebgixwhcqfnp5inzp5x5uohhdy3kvtnyfxc2e5mxiuh34iid.onion/search?q={query}"),
    SearchEngine(name="OSS", url="http://3fzh7yuupdfyjhwt3ugzqqof6ulbcl27ecev33knxe3u7goi3vfn2qqd.onion/oss/index.php?search={query}"),
    SearchEngine(name="Torgol", url="http://torgolnpeouim56dykfob6jh5r2ps2j73enc42s2um4ufob3ny4fcdyd.onion/?q={query}"),
    SearchEngine(name="The Deep Searches", url="http://searchgf7gdtauh7bhnbyed4ivxqmuoat3nm6zfrg3ymkq6mtnpye3ad.onion/search?q={query}"),
]


class OnionSearchParser:
    """Parses onion result links out of an onion search engine page.

    Parsing is non-executing: selectolax only reads the HTML as data.
    """

    def parse_results(self, html: str, engine_hostname: str, limit: int = 25) -> list[str]:
        tree = HTMLParser(html)
        links: list[str] = []
        for node in tree.css("a[href]"):
            href = (node.attributes.get("href") or "").strip()
            if not href:
                continue
            normalized = self._normalize(href, engine_hostname)
            if normalized is None:
                continue
            if normalized not in links:
                links.append(normalized)
            if len(links) >= limit:
                break
        return links

    @staticmethod
    def _normalize(href: str, engine_hostname: str) -> str | None:
        """Return the absolute onion link for ``href``, or None to skip it."""
        lowered = href.lower()
        if lowered.startswith(("javascript:", "data:", "vbscript:", "mailto:")):
            return None
        if "://" not in lowered:
            return None
        try:
            hostname = urlparse(href).hostname
        except ValueError:
            return None
        if not hostname or not hostname.endswith(".onion"):
            return None
        if hostname == engine_hostname:
            return None
        return href.rstrip("/")


class SearchEngineClient:
    """Runs a query against the configured onion search engines."""

    def __init__(
        self,
        settings: DarkwebSettings,
        fetcher: TorFetcher,
        parser: OnionSearchParser | None = None,
    ) -> None:
        self._settings = settings
        self._fetcher = fetcher
        self._parser = parser or OnionSearchParser()

    def search(self, engines: list[SearchEngine], query: str) -> list[SearchResult]:
        """Query all engines concurrently and return deduplicated results.

        A failing engine is logged and skipped; the remaining engines still
        contribute results.
        """
        results: list[SearchResult] = []
        with ThreadPoolExecutor(max_workers=self._settings.search_max_workers) as executor:
            futures = {
                executor.submit(self._search_one, engine, query): engine
                for engine in engines
            }
            for future in as_completed(futures):
                try:
                    results.extend(future.result())
                except CollectorError:
                    continue

        seen: set[str] = set()
        unique: list[SearchResult] = []
        for result in results:
            clean = result.link.rstrip("/")
            if clean in seen:
                continue
            seen.add(clean)
            unique.append(result)
        return unique

    def _search_one(self, engine: SearchEngine, query: str) -> list[SearchResult]:
        url = engine.url.format(query=quote(query, safe=""))
        html = self._fetcher.fetch(url)
        engine_hostname = urlparse(url).hostname or ""
        links = self._parser.parse_results(
            html,
            engine_hostname=engine_hostname,
            limit=max(1, self._settings.max_search_results),
        )
        return [
            SearchResult(title="", link=link, engine=engine.name, query=query)
            for link in links
        ]


__all__ = ["DEFAULT_SEARCH_ENGINES", "OnionSearchParser", "SearchEngineClient"]