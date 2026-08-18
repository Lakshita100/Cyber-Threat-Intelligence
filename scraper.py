import time
import requests
from bs4 import BeautifulSoup
import psycopg2

TOR_PROXIES = {
    'http': 'socks5h://tor:9050',
    'https': 'socks5h://tor:9050'
}

DB_CONFIG = {
    "dbname": "darknet_intel",
    "user": "scraper_user",
    "password": "SecureScraperPassword123",
    "host": "postgres",
    "port": "5432"
}

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0"
}

def insert_to_postgres(url, forum_title, posts_data):
    if not posts_data:
        return
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        cur = conn.cursor()
        
        query = """
            INSERT INTO forum_intel (source_url, raw_html, extracted_text_blocks, processed_status)
            VALUES (%s, %s, %s, 'forum_extracted_readonly');
        """
        
        structured_records = [f"Thread: {forum_title}"]
        for idx, post in enumerate(posts_data, 1):
            structured_records.append(f"Post #{idx} | User: {post['user']} | Content: {post['content']}")
            
        cur.execute(query, (url, f"Forum Title: {forum_title}", structured_records))
        conn.commit()
        print(f"[+] Structured {len(posts_data)} forum entries safely from {url}")
        
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[-] DB insert failed for {url}: {e}")

def scrape_forum_elements(url):
    # Automated Scheme Catch: Enforce dark web HTTP prefixes dynamically
    if not url.startswith(('http://', 'https://')):
        url = f"http://{url}"

    print(f"[*] Accessing Forum Target: {url}")
    try:
        response = requests.get(url, proxies=TOR_PROXIES, headers=HEADERS, timeout=45)
        if response.status_code != 200:
            print(f"[-] Skipped {url}: HTTP {response.status_code}")
            return
            
        soup = BeautifulSoup(response.text, 'html.parser')
        
        title_element = soup.find(['h1', 'h2', 'title', '.p-title-value'])
        forum_title = title_element.get_text(strip=True) if title_element else "Unknown Forum Thread"
        
        forum_posts = []
        post_containers = soup.find_all(['article', 'div', 'tr'], class_=[
            'message-body', 'post-text', 'post_body', 'message-content', 
            'p-body-pageContent', 'postb_c', 'content', 'post-message'
        ])
        
        for container in post_containers:
            user_element = container.find_parent().find(['a', 'div', 'span'], class_=['username', 'author', 'poster']) if container.find_parent() else None
            username = user_element.get_text(strip=True) if user_element else "Anonymous_User"
            content_text = container.get_text(strip=True)
            
            if len(content_text) > 15:
                forum_posts.append({
                    "user": username,
                    "content": content_text
                })
                
        if not forum_posts:
            for row in soup.find_all('td', class_=['postbody', 'message']):
                content_text = row.get_text(strip=True)
                if len(content_text) > 15:
                    forum_posts.append({"user": "Forum_User", "content": content_text})

        insert_to_postgres(url, forum_title, forum_posts)

    except Exception as e:
        print(f"[-] Connection or parsing error on forum {url}: {e}")

def run_pipeline():
    try:
        with open("targets.txt", "r") as f:
            target_links = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print("[-] targets.txt missing in workspace folder.")
        return

    for url in target_links:
        scrape_forum_elements(url)
        time.sleep(5)

if __name__ == "__main__":
    run_pipeline()
