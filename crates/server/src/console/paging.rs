// SPDX-License-Identifier: AGPL-3.0-only

//! Lane l (P12a): lists in pages. Above a list, "1–100 of 1,240" and
//! the page size ([`SIZES`]); under it, the page numbers with Previous
//! and Next. Each link is the page's own address (what the address bar
//! shows, and a reload shows again) and, for a list that is a part of a
//! page, the part's address too, which htmx loads in its place while it
//! puts the page's address in the bar. A filter typed or a page size
//! picked returns to the first page, and says the page's address in
//! place of the one in the bar ([`addressed`]): no step back for each
//! letter.

use super::*;

/// The page sizes offered.
pub(crate) const SIZES: [usize; 4] = [50, 100, 200, 500];

/// The page size unless one is asked.
pub(crate) const SIZE: usize = 100;

/// A page number (from 1) and size as a query gives them, as text:
/// anything else is the first page, of [`SIZE`] rows.
pub(crate) fn asked(page: &str, per: &str) -> (usize, usize) {
    let page = page.trim().parse::<usize>().ok().filter(|p| *p >= 1);
    let per = per.trim().parse::<usize>().ok();
    (
        page.unwrap_or(1),
        per.filter(|p| SIZES.contains(p)).unwrap_or(SIZE),
    )
}

/// Pages of `per` that `total` rows fill (one when there are none).
pub(crate) fn pages(total: usize, per: usize) -> usize {
    total.div_ceil(per.max(1)).max(1)
}

/// The page shown of `page` asked (past the last, the last) of `per`
/// rows of `total`, and the rows of it (counted from 0).
pub(crate) fn window(page: usize, per: usize, total: usize) -> (usize, std::ops::Range<usize>) {
    let page = page.clamp(1, pages(total, per));
    let from = (page - 1) * per;
    (page, from..(from + per).min(total))
}

/// A link to a page.
pub struct PageLink {
    pub label: String,
    /// The page's address; the part's (empty: a whole page).
    pub href: String,
    pub part: String,
    /// The page shown.
    pub on: bool,
}

/// What the pager shows of a list.
#[derive(Default)]
pub struct Pager {
    /// "1–100 of 1,240"; empty when there is no row.
    pub count: String,
    /// The page sizes, the one shown on.
    pub sizes: Vec<(usize, bool)>,
    /// Page numbers; `None` stands for those left out (…).
    pub links: Vec<Option<PageLink>>,
    pub prev: Option<PageLink>,
    pub next: Option<PageLink>,
    pub pages: usize,
    /// Ids' start (`pkg`: `pkg-per`, its filter form `pkg-f`).
    pub id: &'static str,
    /// The part's address, which the size menu loads with the filter's
    /// values (from its form, `ID-f`; empty: a whole page, whose size
    /// menu sends its own form).
    pub part: String,
    /// What a part's link replaces, and how (htmx).
    pub target: String,
    pub swap: &'static str,
    /// The filter's values, for a whole page's size menu: (name, value).
    pub keep: Vec<(String, String)>,
    /// Where a whole page's size menu sends them.
    pub action: String,
}

/// `base` (which may have a query already) with the query `pairs`
/// added, those with a value.
pub(crate) fn with_query(base: &str, pairs: &[(&str, &str)]) -> String {
    let q = super::server_jobs::query_of(pairs);
    match (q.is_empty(), base.contains('?')) {
        (true, _) => base.to_string(),
        (false, true) => format!("{base}&{q}"),
        (false, false) => format!("{base}?{q}"),
    }
}

/// A list's place in its pages, and the addresses of its pages.
pub(crate) struct Paged<'a> {
    pub total: usize,
    pub page: usize,
    pub per: usize,
    /// The page's address and the part's (empty: a whole page), each
    /// without the filter's values, which `params` gives.
    pub page_base: &'a str,
    pub part_base: &'a str,
    pub params: Vec<(&'a str, String)>,
    pub id: &'static str,
    pub target: &'a str,
    pub swap: &'static str,
}

impl Paged<'_> {
    /// Page `n`'s address from `base` (empty: none), size and filter
    /// kept; the first page and the usual size are not said.
    fn addr(&self, base: &str, n: usize) -> String {
        if base.is_empty() {
            return String::new();
        }
        let (page, per) = (n.to_string(), self.per.to_string());
        let mut pairs: Vec<(&str, &str)> =
            self.params.iter().map(|(k, v)| (*k, v.as_str())).collect();
        if n > 1 {
            pairs.push(("page", &page));
        }
        if self.per != SIZE {
            pairs.push(("per", &per));
        }
        with_query(base, &pairs)
    }

    /// The page's own address, as the address bar should show it.
    pub(crate) fn href(&self) -> String {
        self.addr(self.page_base, self.page)
    }

    fn link(&self, n: usize, label: String) -> PageLink {
        PageLink {
            label,
            href: self.addr(self.page_base, n),
            part: self.addr(self.part_base, n),
            on: n == self.page,
        }
    }

    pub(crate) fn pager(&self) -> Pager {
        let pages = pages(self.total, self.per);
        let page = self.page.clamp(1, pages);
        let count = match self.total {
            0 => String::new(),
            t => {
                let from = (page - 1) * self.per + 1;
                let to = (page * self.per).min(t);
                format!(
                    "{}–{} of {}",
                    thousands(from as i64),
                    thousands(to as i64),
                    thousands(t as i64)
                )
            }
        };
        // The first and the last, and two either side of the one shown.
        let mut links = Vec::new();
        if pages > 1 {
            for n in 1..=pages {
                let near = n + 2 >= page && n <= page + 2;
                if n == 1 || n == pages || near {
                    links.push(Some(self.link(n, thousands(n as i64))));
                } else if links.last().is_some_and(Option::is_some) {
                    links.push(None);
                }
            }
        }
        Pager {
            count,
            sizes: SIZES.iter().map(|s| (*s, *s == self.per)).collect(),
            prev: (page > 1).then(|| self.link(page - 1, "Previous".into())),
            next: (page < pages).then(|| self.link(page + 1, "Next".into())),
            links,
            pages,
            id: self.id,
            part: self.part_base.to_string(),
            target: self.target.to_string(),
            swap: self.swap,
            keep: self
                .params
                .iter()
                .filter(|(_, v)| !v.is_empty())
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
            action: self
                .page_base
                .split('?')
                .next()
                .unwrap_or_default()
                .to_string(),
        }
    }
}

/// Answer `r` with the page's address `href` in place of the one in
/// the address bar, when it answers one of a list's controls `ids` (its
/// filter, its page size: htmx says which in `HX-Trigger`); the page's
/// first load and its page links (which put their own) change nothing.
pub(crate) fn addressed(
    mut r: Response,
    headers: &HeaderMap,
    ids: &[&str],
    href: &str,
) -> Response {
    let by = headers
        .get("hx-trigger")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if headers.contains_key("hx-request")
        && ids.contains(&by)
        && let Ok(v) = HeaderValue::from_str(href)
    {
        r.headers_mut().insert("HX-Replace-Url", v);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paged(total: usize, page: usize, per: usize) -> Pager {
        Paged {
            total,
            page,
            per,
            page_base: "/r/acme?tab=packages",
            part_base: "/r/acme/packages",
            params: vec![("q", "hel lo".into()), ("dist", String::new())],
            id: "pkg",
            target: "#tab",
            swap: "innerHTML",
        }
        .pager()
    }

    /// A page asked as text: anything but a page from 1 and a size
    /// offered is the first page of the usual size.
    #[test]
    fn pages_asked() {
        assert_eq!(asked("3", "200"), (3, 200));
        assert_eq!(asked("0", "7"), (1, SIZE));
        assert_eq!(asked("x", ""), (1, SIZE));
        assert_eq!(pages(0, 100), 1);
        assert_eq!(pages(1240, 100), 13);
    }

    /// "1–100 of 1,240"; the first, the last and two either side of the
    /// one shown; each link the page's address and the part's, the
    /// first page and the usual size not said.
    #[test]
    fn pager_counts_and_links() {
        let p = paged(1240, 7, 100);
        assert_eq!(p.count, "601–700 of 1,240");
        let shown: Vec<String> = p
            .links
            .iter()
            .map(|l| l.as_ref().map_or("…".into(), |l| l.label.clone()))
            .collect();
        assert_eq!(shown, ["1", "…", "5", "6", "7", "8", "9", "…", "13"]);
        let first = p.links[0].as_ref().unwrap();
        assert_eq!(first.href, "/r/acme?tab=packages&q=hel%20lo");
        assert_eq!(first.part, "/r/acme/packages?q=hel%20lo");
        let prev = p.prev.unwrap();
        assert_eq!(prev.href, "/r/acme?tab=packages&q=hel%20lo&page=6");
        assert!(p.links[4].as_ref().unwrap().on);
        let p = paged(1240, 1, 500);
        assert_eq!(p.count, "1–500 of 1,240");
        assert!(p.prev.is_none());
        assert_eq!(
            p.next.unwrap().part,
            "/r/acme/packages?q=hel%20lo&page=2&per=500"
        );
        // One page: no numbers; none: no count.
        assert!(paged(40, 1, 100).links.is_empty());
        assert_eq!(paged(0, 1, 100).count, "");
    }
}
