"""Render the product site separately from the offline simulation."""
from pathlib import Path
from shutil import copyfile

ROOT = Path("web/website")
BASE = "https://jainam1182s.github.io/Python-Web-Log-Analyzer/"
REPO = "https://github.com/Jainam1182s/Python-Web-Log-Analyzer"
PAGES = {
    "index": ("Investigate security events", "Analyze authorized web logs locally, review suspicious sign-ins and export evidence. Explore an interactive synthetic investigation."),
    "security": ("Security and privacy", "Review storage, permissions and the boundaries of local monitoring."),
    "about": ("About the project", "Meet the developer and inspect tests, benchmarks and project history."),
    "docs": ("Get started", "Try a simulation, scan a local log or connect an authorized source."),
    "download": ("Download Web Log Analyzer", "Get the source code and compare desktop, mobile and server options."),
    "404": ("Page not found", "Return to the Web Log Analyzer website."),
}
LINKS = {"index.html#features":"Product","index.html#uses":"Use cases","security.html":"Security",
         "about.html":"About","docs.html":"Docs","demo.html":"Live demo"}


def render(folder):
    layout = (ROOT / "layout.html").read_text("utf8")
    copyfile(ROOT / "site.css",folder / "site.css")
    copyfile("web/console/shield.svg",folder / "shield.svg")
    urls = []
    for name,(title,desc) in PAGES.items():
        target = name+".html"
        url = BASE if name=="index" else BASE+target
        if name!="404":
            urls.append("<url><loc>"+url+"</loc></url>")
        body = (ROOT / (("home" if name=="index" else name)+".html")).read_text("utf8")
        nav = "".join('<a href="'+href+'"'+(' aria-current="page"' if href==target else '')+'>'+label+'</a>'
                      for href,label in LINKS.items())
        page = layout
        for key,value in dict(BODY=body,TITLE=title,DESC=desc,LINKS=nav,URL=url,REPO=REPO).items():
            page = page.replace("@"+key+"@",value)
        if name=="404":
            page = page.replace('href="','href="'+BASE).replace(BASE+"https://","https://").replace('src="shield','src="'+BASE+'shield')
        (folder/target).write_text(page,encoding="utf8")
    (folder/"sitemap.xml").write_text('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'+
                                     "".join(urls)+"</urlset>",encoding="utf8")
    (folder/"robots.txt").write_text("User-agent: *\nAllow: /\nSitemap: "+BASE+"sitemap.xml\n",encoding="utf8")
