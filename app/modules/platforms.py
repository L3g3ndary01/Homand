"""Curated platform list for username enumeration.

Detection logic per platform:
  * HTTP 404        -> not found
  * 401/403         -> blocked (login wall / bot protection)
  * 429             -> rate limited
  * 200 + `found`   -> exists only if any substring in body
  * 200 + `not_found` -> exists unless any substring in body
  * 200 + neither   -> exists

Platforms marked `blocked: True` require authentication or render as a JS app
shell, so their existence cannot be verified reliably without a session.
Platforms marked `insecure: True` use wildcard/self-signed certificates and are
probed with TLS verification disabled.
"""
PLATFORMS = [
    {"name": "GitHub", "url": "https://github.com/{user}"},
    {"name": "GitLab", "url": "https://gitlab.com/{user}"},
    {"name": "Bitbucket", "url": "https://bitbucket.org/{user}", "not_found": ["This user does not exist"]},
    {"name": "Reddit", "url": "https://www.reddit.com/user/{user}/about.json"},
    {"name": "Hacker News", "url": "https://news.ycombinator.com/user?id={user}", "not_found": ["No such user"]},
    {"name": "Chess.com", "url": "https://www.chess.com/member/{user}", "not_found": ["Page Not Found"]},
    {"name": "Steam", "url": "https://steamcommunity.com/id/{user}", "not_found": ["The specified profile could not be found"]},
    {"name": "Keybase", "url": "https://keybase.io/{user}", "not_found": ["not found"]},
    {"name": "Pastebin", "url": "https://pastebin.com/u/{user}", "not_found": ["User Not Found", "404"]},
    {"name": "Replit", "url": "https://replit.com/@{user}", "not_found": ["Page not found", "404"]},
    {"name": "Dev.to", "url": "https://dev.to/{user}", "not_found": ["Page not found"]},
    {"name": "Codewars", "url": "https://www.codewars.com/users/{user}", "not_found": ["404", "page not found"]},
    {"name": "LeetCode", "url": "https://leetcode.com/{user}/", "not_found": ["Profile Not Found", "404"]},
    {"name": "TryHackMe", "url": "https://tryhackme.com/p/{user}", "not_found": ["Page Not Found"]},
    {"name": "HackerRank", "url": "https://www.hackerrank.com/{user}", "not_found": ["404"]},
    {"name": "Codeforces", "url": "https://codeforces.com/profile/{user}", "blocked": True},
    {"name": "Behance", "url": "https://www.behance.net/{user}", "not_found": ["Page Not Found"]},
    {"name": "Dribbble", "url": "https://dribbble.com/{user}", "not_found": ["Page not found"]},
    {"name": "SoundCloud", "url": "https://soundcloud.com/{user}", "not_found": ["Not Found", "404"]},
    {"name": "Mixcloud", "url": "https://www.mixcloud.com/{user}/", "not_found": ["Page not found", "Oops", "404"]},
    {"name": "Twitch", "url": "https://www.twitch.tv/{user}", "blocked": True},
    {"name": "Tumblr", "url": "https://{user}.tumblr.com", "insecure": True, "not_found": ["There's nothing here", "Do you want to register"]},
    {"name": "Medium", "url": "https://medium.com/@{user}", "not_found": ["Page not found", "PAGE NOT FOUND", "could not be found", "404"]},
    {"name": "WordPress.com", "url": "https://{user}.wordpress.com", "blocked": True},
    {"name": "Substack", "url": "https://{user}.substack.com", "insecure": True, "not_found": ["Page not found", "404", "No posts"]},
    {"name": "Mastodon.social", "url": "https://mastodon.social/@{user}", "not_found": ["This account doesn’t exist"]},
    {"name": "Gravatar", "url": "https://en.gravatar.com/{user}", "not_found": ["Profile not found"]},
    {"name": "PyPI", "url": "https://pypi.org/user/{user}/", "blocked": True},
    {"name": "npm", "url": "https://www.npmjs.com/~{user}", "not_found": ["Page not found"]},
    {"name": "Docker Hub", "url": "https://hub.docker.com/u/{user}", "not_found": ["404", "Page Not Found"]},
    {"name": "Expo", "url": "https://expo.dev/@{user}", "not_found": ["404", "Page Not Found"]},
    {"name": "Flickr", "url": "https://www.flickr.com/people/{user}", "not_found": ["Page not found"]},
    {"name": "Vimeo", "url": "https://vimeo.com/{user}", "not_found": ["404"]},
    {"name": "LiveJournal", "url": "https://{user}.livejournal.com", "insecure": True, "not_found": ["unknown user"]},
    {"name": "OpenStreetMap", "url": "https://www.openstreetmap.org/user/{user}", "not_found": ["The user doesn't exist"]},
    {"name": "Last.fm", "url": "https://www.last.fm/user/{user}", "not_found": ["404"]},
    {"name": "SourceForge", "url": "https://sourceforge.net/u/{user}", "not_found": ["404", "page not found"]},
    {"name": "Telegram", "url": "https://t.me/{user}", "found": ["tgme_page_title"]},
    {"name": "Blogspot", "url": "https://{user}.blogspot.com", "insecure": True, "not_found": ["Blog not found"]},
    {"name": "Scratch", "url": "https://scratch.mit.edu/users/{user}/", "not_found": ["Page not found"]},
    {"name": "Pexels", "url": "https://www.pexels.com/@{user}", "not_found": ["404", "Page not found"]},
    {"name": "Unsplash", "url": "https://unsplash.com/@{user}", "not_found": ["404", "Page not found"]},
    {"name": "Fiverr", "url": "https://www.fiverr.com/{user}", "not_found": ["404", "Page not found"]},
    {"name": "Product Hunt", "url": "https://www.producthunt.com/@{user}", "not_found": ["404", "Page not found"]},
    {"name": "CodePen", "url": "https://codepen.io/{user}", "not_found": ["Page not found"]},
    {"name": "Wattpad", "url": "https://www.wattpad.com/user/{user}", "not_found": ["404"]},
    {"name": "DeviantArt", "url": "https://www.deviantart.com/{user}", "not_found": ["Page Not Found", "no longer active"]},
    {"name": "Kickstarter", "url": "https://www.kickstarter.com/profile/{user}", "not_found": ["Page not found", "404"]},
    {"name": "Patreon", "url": "https://www.patreon.com/{user}", "not_found": ["404", "This creator has not set up"]},
    {"name": "Disqus", "url": "https://disqus.com/by/{user}", "not_found": ["404"]},
    {"name": "Snapchat", "url": "https://www.snapchat.com/add/{user}", "not_found": ["Couldn't find this user", "404"]},
    {"name": "Roblox", "url": "https://www.roblox.com/user.aspx?username={user}", "blocked": True},
    {"name": "Wikipedia", "url": "https://en.wikipedia.org/wiki/User:{user}", "not_found": ["There is currently no text in this page"]},
    {"name": "Kongregate", "url": "https://www.kongregate.com/accounts/{user}", "not_found": ["Page not found", "404"]},
    {"name": "OpenSea", "url": "https://opensea.io/{user}", "not_found": ["Page not found", "404"]},
    # Login-walled / JS-app platforms - existence cannot be verified reliably
    {"name": "Instagram", "url": "https://www.instagram.com/{user}/", "blocked": True},
    {"name": "TikTok", "url": "https://www.tiktok.com/@{user}", "blocked": True},
    {"name": "X (Twitter)", "url": "https://x.com/{user}", "blocked": True},
    {"name": "Facebook", "url": "https://www.facebook.com/{user}", "blocked": True},
    {"name": "LinkedIn", "url": "https://www.linkedin.com/in/{user}", "blocked": True},
    {"name": "Pinterest", "url": "https://www.pinterest.com/{user}/", "blocked": True},
    {"name": "Ello", "url": "https://ello.co/{user}", "blocked": True},
    {"name": "VK", "url": "https://vk.com/{user}", "blocked": True},
    {"name": "Ask.fm", "url": "https://ask.fm/{user}", "blocked": True},
]
