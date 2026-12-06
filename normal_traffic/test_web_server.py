#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
complete_test_server.py

A complete test web server for validating Snort false positives
- supports every feature of natural_legitimate_traffic.py
- includes search, POST, file upload and an API
- has a real HTML link structure so that natural browsing works
"""

from flask import Flask, request, jsonify, render_template_string, redirect, send_file
import os
import time
import json
from datetime import datetime
import io
import base64

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16 MB maximum upload

# ===========================================
# HTML templates
# ===========================================

BASE_TEMPLATE = """
<!DOCTYPE html>
<html lang="ko">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }}</title>
    <link rel="stylesheet" href="/static/style.css">
    <link rel="icon" href="/favicon.ico">
</head>
<body>
    <header>
        <div class="container">
            <img src="/static/logo.png" alt="Logo" class="logo">
            <nav>
                <a href="/">Home</a>
                <a href="/about">About</a>
                <a href="/products">Products</a>
                <a href="/search?q=">Search</a>
                <a href="/contact">Contact</a>
                <a href="/upload">Upload</a>
            </nav>
        </div>
    </header>
    <main class="container">
        {% block content %}{% endblock %}
    </main>
    <footer>
        <p>&copy; 2025 Test Site for DDoS Research</p>
    </footer>
    <script src="/static/app.js"></script>
</body>
</html>
"""

HOME_PAGE = BASE_TEMPLATE.replace('{% block content %}', """
    <h1>Welcome to Test Site</h1>
    <p>This is a test website for DDoS defense research and Snort IPS validation.</p>
    
    <section class="features">
        <h2>Site Features</h2>
        <div class="feature-grid">
            <div class="feature-card">
                <h3><a href="/products">Products</a></h3>
                <p>Browse our product catalog with categories and detailed pages.</p>
            </div>
            <div class="feature-card">
                <h3><a href="/search?q=laptop">Search</a></h3>
                <p>Full-text search functionality with query parameters.</p>
            </div>
            <div class="feature-card">
                <h3><a href="/contact">Contact</a></h3>
                <p>Send us a message through our contact form.</p>
            </div>
            <div class="feature-card">
                <h3><a href="/upload">Upload</a></h3>
                <p>File upload functionality for testing.</p>
            </div>
        </div>
    </section>

    <section class="api-info">
        <h2>API Endpoints</h2>
        <ul>
            <li><a href="/api/health">/api/health</a> - Health check</li>
            <li><a href="/api/status">/api/status</a> - Server status</li>
            <li><a href="/api/products">/api/products</a> - Product list (JSON)</li>
            <li><a href="/api/v1/products">/api/v1/products</a> - Products v1</li>
        </ul>
    </section>

    <section class="links">
        <h2>More Pages</h2>
        <ul>
            <li><a href="/blog">Blog</a></li>
            <li><a href="/faq">FAQ</a></li>
            <li><a href="/terms">Terms of Service</a></li>
            <li><a href="/privacy">Privacy Policy</a></li>
        </ul>
    </section>
""").replace('{% endblock %}', '')

PRODUCTS_PAGE = BASE_TEMPLATE.replace('{% block content %}', """
    <h1>Products</h1>
    
    <div class="search-box">
        <form action="/search" method="GET">
            <input type="text" name="q" placeholder="Search products..." value="{{ query }}">
            <button type="submit">Search</button>
        </form>
    </div>

    <div class="categories">
        <h2>Categories</h2>
        <nav class="category-nav">
            <a href="/products/category/electronics">Electronics</a>
            <a href="/products/category/computers">Computers</a>
            <a href="/products/category/accessories">Accessories</a>
            <a href="/products/category/networking">Networking</a>
        </nav>
    </div>

    <div class="product-list">
        <h2>All Products</h2>
        <div class="product-grid">
            {% for product in products %}
            <div class="product-card">
                <img src="/static/product-{{ product.id }}.png" alt="{{ product.name }}">
                <h3><a href="/products/{{ product.id }}">{{ product.name }}</a></h3>
                <p class="price">${{ product.price }}</p>
                <p class="description">{{ product.description }}</p>
            </div>
            {% endfor %}
        </div>
    </div>
""").replace('{% endblock %}', '')

PRODUCT_DETAIL_PAGE = BASE_TEMPLATE.replace('{% block content %}', """
    <nav class="breadcrumb">
        <a href="/">Home</a> &gt; 
        <a href="/products">Products</a> &gt; 
        {{ product.name }}
    </nav>

    <div class="product-detail">
        <div class="product-image">
            <img src="/static/product-{{ product.id }}.png" alt="{{ product.name }}">
        </div>
        <div class="product-info">
            <h1>{{ product.name }}</h1>
            <p class="price">${{ product.price }}</p>
            <p class="description">{{ product.description }}</p>
            
            <div class="product-meta">
                <p><strong>SKU:</strong> {{ product.sku }}</p>
                <p><strong>Category:</strong> <a href="/products/category/{{ product.category }}">{{ product.category }}</a></p>
                <p><strong>Stock:</strong> {{ product.stock }} units</p>
            </div>

            <button onclick="alert('Added to cart!')">Add to Cart</button>
        </div>
    </div>

    <div class="related-products">
        <h2>Related Products</h2>
        <div class="product-grid">
            {% for rel in related %}
            <div class="product-card">
                <h3><a href="/products/{{ rel.id }}">{{ rel.name }}</a></h3>
                <p class="price">${{ rel.price }}</p>
            </div>
            {% endfor %}
        </div>
    </div>
""").replace('{% endblock %}', '')

SEARCH_PAGE = BASE_TEMPLATE.replace('{% block content %}', """
    <h1>Search Results</h1>
    
    <div class="search-box">
        <form action="/search" method="GET">
            <input type="text" name="q" placeholder="Search..." value="{{ query }}" autofocus>
            <button type="submit">Search</button>
        </form>
    </div>

    {% if query %}
    <div class="search-results">
        <p>Found <strong>{{ result_count }}</strong> results for "{{ query }}"</p>
        
        <div class="results-list">
            {% for result in results %}
            <div class="result-item">
                <h3><a href="{{ result.url }}">{{ result.title }}</a></h3>
                <p class="url">{{ result.url }}</p>
                <p class="snippet">{{ result.snippet }}</p>
            </div>
            {% endfor %}
        </div>
        
        {% if result_count == 0 %}
        <div class="no-results">
            <p>No results found. Try different keywords.</p>
            <p>Suggestions:</p>
            <ul>
                <li><a href="/search?q=laptop">laptop</a></li>
                <li><a href="/search?q=mouse">mouse</a></li>
                <li><a href="/search?q=keyboard">keyboard</a></li>
            </ul>
        </div>
        {% endif %}
    </div>
    {% else %}
    <div class="search-suggestions">
        <h2>Popular Searches</h2>
        <ul>
            <li><a href="/search?q=wireless+earbuds">wireless earbuds</a></li>
            <li><a href="/search?q=usb+c+charger">usb c charger</a></li>
            <li><a href="/search?q=laptop+stand">laptop stand</a></li>
            <li><a href="/search?q=mechanical+keyboard">mechanical keyboard</a></li>
        </ul>
    </div>
    {% endif %}
""").replace('{% endblock %}', '')

CONTACT_PAGE = BASE_TEMPLATE.replace('{% block content %}', """
    <h1>Contact Us</h1>
    
    {% if submitted %}
    <div class="success-message">
        <h2>Thank you, {{ name }}!</h2>
        <p>We received your message and will respond to <strong>{{ email }}</strong> soon.</p>
        <p><a href="/">Return to Home</a></p>
    </div>
    {% else %}
    <div class="contact-form">
        <form method="POST" action="/contact">
            <div class="form-group">
                <label for="name">Name *</label>
                <input type="text" id="name" name="name" required placeholder="John Doe">
            </div>
            
            <div class="form-group">
                <label for="email">Email *</label>
                <input type="email" id="email" name="email" required placeholder="john@example.com">
            </div>
            
            <div class="form-group">
                <label for="subject">Subject *</label>
                <select id="subject" name="subject" required>
                    <option value="">-- Select Subject --</option>
                    <option value="Product Inquiry">Product Inquiry</option>
                    <option value="Shipping Question">Shipping Question</option>
                    <option value="Return Policy">Return Policy</option>
                    <option value="Partnership">Partnership</option>
                    <option value="Technical Support">Technical Support</option>
                    <option value="Other">Other</option>
                </select>
            </div>
            
            <div class="form-group">
                <label for="message">Message *</label>
                <textarea id="message" name="message" rows="6" required placeholder="Your message here..."></textarea>
            </div>
            
            <button type="submit">Send Message</button>
        </form>
    </div>
    {% endif %}
""").replace('{% endblock %}', '')

UPLOAD_PAGE = BASE_TEMPLATE.replace('{% block content %}', """
    <h1>File Upload</h1>
    
    {% if uploaded %}
    <div class="success-message">
        <h2>Upload Successful!</h2>
        <p><strong>Filename:</strong> {{ filename }}</p>
        <p><strong>Size:</strong> {{ filesize }} bytes</p>
        <p><strong>Type:</strong> {{ filetype }}</p>
        <p><a href="/upload">Upload Another File</a></p>
    </div>
    {% else %}
    <div class="upload-form">
        <form method="POST" action="/upload" enctype="multipart/form-data">
            <div class="form-group">
                <label for="file">Select File *</label>
                <input type="file" id="file" name="file" required>
                <p class="help-text">Maximum file size: 16MB</p>
            </div>
            
            <div class="form-group">
                <label for="description">Description (optional)</label>
                <textarea id="description" name="description" rows="3" placeholder="Describe your file..."></textarea>
            </div>
            
            <button type="submit">Upload</button>
        </form>
    </div>
    {% endif %}
""").replace('{% endblock %}', '')

# ===========================================
# product data (dummy)
# ===========================================

PRODUCTS = [
    {
        "id": 1, "name": "Wireless Earbuds Pro", "price": 129.99, 
        "category": "electronics", "sku": "WE-PRO-001",
        "description": "High-quality wireless earbuds with active noise cancellation",
        "stock": 45
    },
    {
        "id": 2, "name": "USB-C Charger 65W", "price": 39.99,
        "category": "accessories", "sku": "CHG-65W-002",
        "description": "Fast charging USB-C adapter for laptops and phones",
        "stock": 120
    },
    {
        "id": 3, "name": "Ergonomic Laptop Stand", "price": 49.99,
        "category": "accessories", "sku": "LS-ERG-003",
        "description": "Adjustable aluminum laptop stand for better posture",
        "stock": 78
    },
    {
        "id": 4, "name": "Mechanical Keyboard RGB", "price": 149.99,
        "category": "computers", "sku": "KB-RGB-004",
        "description": "Gaming mechanical keyboard with customizable RGB lighting",
        "stock": 32
    },
    {
        "id": 5, "name": "Smartwatch Band (22mm)", "price": 19.99,
        "category": "accessories", "sku": "SWB-22-005",
        "description": "Silicone replacement band for 22mm smartwatches",
        "stock": 200
    },
    {
        "id": 6, "name": "Dual Monitor Arm", "price": 89.99,
        "category": "accessories", "sku": "MA-DUL-006",
        "description": "Adjustable dual monitor mount for desks",
        "stock": 15
    },
    {
        "id": 7, "name": "Noise Cancelling Headphones", "price": 299.99,
        "category": "electronics", "sku": "HP-NC-007",
        "description": "Premium over-ear headphones with ANC technology",
        "stock": 25
    },
    {
        "id": 8, "name": "Portable SSD 1TB", "price": 119.99,
        "category": "computers", "sku": "SSD-1TB-008",
        "description": "Ultra-fast portable solid state drive",
        "stock": 60
    },
    {
        "id": 9, "name": "WiFi 6 Router", "price": 179.99,
        "category": "networking", "sku": "RT-W6-009",
        "description": "High-performance WiFi 6 wireless router",
        "stock": 40
    },
    {
        "id": 10, "name": "1080p Webcam", "price": 79.99,
        "category": "computers", "sku": "WC-1080-010",
        "description": "Full HD webcam with auto-focus and built-in mic",
        "stock": 95
    },
]

# ===========================================
# route handlers
# ===========================================

@app.route('/')
def home():
    """Home page"""
    return HOME_PAGE.replace('{{ title }}', 'Home - Test Site')

@app.route('/about')
def about():
    """About page"""
    html = BASE_TEMPLATE.replace('{% block content %}', """
        <h1>About Us</h1>
        <p>This is a test website created for DDoS defense research and Snort IPS validation.</p>
        
        <h2>Our Mission</h2>
        <p>To provide a realistic testing environment for cybersecurity research.</p>
        
        <h2>Features</h2>
        <ul>
            <li>Product catalog with search functionality</li>
            <li>Contact form with POST handling</li>
            <li>File upload capabilities</li>
            <li>RESTful API endpoints</li>
            <li>Responsive HTML structure</li>
        </ul>
        
        <p><a href="/">Back to Home</a></p>
    """).replace('{% endblock %}', '')
    return html.replace('{{ title }}', 'About Us')

@app.route('/products')
def products():
    """Product list"""
    query = request.args.get('q', '')
    
    # filter when a search term is given
    if query:
        filtered = [p for p in PRODUCTS if query.lower() in p['name'].lower()]
    else:
        filtered = PRODUCTS
    
    html = render_template_string(
        PRODUCTS_PAGE.replace('{{ title }}', 'Products'),
        products=filtered,
        query=query
    )
    return html

@app.route('/products/<int:product_id>')
def product_detail(product_id):
    """Product detail"""
    product = next((p for p in PRODUCTS if p['id'] == product_id), None)
    
    if not product:
        return "Product not found", 404
    
    # related products (same category)
    related = [p for p in PRODUCTS if p['category'] == product['category'] and p['id'] != product_id][:3]
    
    html = render_template_string(
        PRODUCT_DETAIL_PAGE.replace('{{ title }}', product['name']),
        product=product,
        related=related
    )
    return html

@app.route('/products/category/<category>')
def product_category(category):
    """Products by category"""
    filtered = [p for p in PRODUCTS if p['category'] == category]
    
    html = render_template_string(
        PRODUCTS_PAGE.replace('{{ title }}', f'Category: {category.title()}'),
        products=filtered,
        query=''
    )
    return html

@app.route('/search')
def search():
    """Search page"""
    query = request.args.get('q', '').strip()
    
    results = []
    if query:
        # product search
        for p in PRODUCTS:
            if query.lower() in p['name'].lower() or query.lower() in p['description'].lower():
                results.append({
                    'title': p['name'],
                    'url': f"/products/{p['id']}",
                    'snippet': p['description']
                })
        
        # page search (dummy)
        if 'about' in query.lower():
            results.append({
                'title': 'About Us',
                'url': '/about',
                'snippet': 'Learn more about our test website and mission.'
            })
        if 'contact' in query.lower():
            results.append({
                'title': 'Contact Us',
                'url': '/contact',
                'snippet': 'Get in touch with our team.'
            })
    
    html = render_template_string(
        SEARCH_PAGE.replace('{{ title }}', f'Search: {query}' if query else 'Search'),
        query=query,
        results=results,
        result_count=len(results)
    )
    return html

@app.route('/contact', methods=['GET', 'POST'])
def contact():
    """Contact form"""
    if request.method == 'POST':
        name = request.form.get('name', '')
        email = request.form.get('email', '')
        subject = request.form.get('subject', '')
        message = request.form.get('message', '')
        
        # print to the log (a real server would store this in a database)
        print(f"[CONTACT] From: {name} <{email}>, Subject: {subject}")
        print(f"[CONTACT] Message: {message}")
        
        html = render_template_string(
            CONTACT_PAGE.replace('{{ title }}', 'Contact - Thank You'),
            submitted=True,
            name=name,
            email=email
        )
        return html
    
    html = render_template_string(
        CONTACT_PAGE.replace('{{ title }}', 'Contact Us'),
        submitted=False
    )
    return html

@app.route('/upload', methods=['GET', 'POST'])
def upload():
    """File upload"""
    if request.method == 'POST':
        if 'file' not in request.files:
            return "No file uploaded", 400
        
        file = request.files['file']
        if file.filename == '':
            return "No file selected", 400
        
        description = request.form.get('description', '')
        
        # file information (a real server would store the file)
        filename = file.filename
        file_content = file.read()
        filesize = len(file_content)
        filetype = file.content_type or 'unknown'
        
        print(f"[UPLOAD] File: {filename}, Size: {filesize}, Type: {filetype}")
        print(f"[UPLOAD] Description: {description}")
        
        html = render_template_string(
            UPLOAD_PAGE.replace('{{ title }}', 'Upload - Success'),
            uploaded=True,
            filename=filename,
            filesize=filesize,
            filetype=filetype
        )
        return html
    
    html = render_template_string(
        UPLOAD_PAGE.replace('{{ title }}', 'File Upload'),
        uploaded=False
    )
    return html

# ===========================================
# API endpoints
# ===========================================

@app.route('/api/health')
def api_health():
    """Health check API"""
    return jsonify({
        "status": "ok",
        "timestamp": datetime.now().isoformat(),
        "uptime": time.time(),
        "version": "1.0.0"
    })

@app.route('/api/status')
def api_status():
    """Server status API"""
    return jsonify({
        "server": "running",
        "version": "1.0.0",
        "environment": "test",
        "products_count": len(PRODUCTS),
        "timestamp": datetime.now().isoformat()
    })

@app.route('/api/products')
def api_products():
    """Product list API"""
    # filtering through query parameters is possible
    category = request.args.get('category')
    min_price = request.args.get('min_price', type=float)
    max_price = request.args.get('max_price', type=float)
    
    filtered = PRODUCTS
    
    if category:
        filtered = [p for p in filtered if p['category'] == category]
    if min_price is not None:
        filtered = [p for p in filtered if p['price'] >= min_price]
    if max_price is not None:
        filtered = [p for p in filtered if p['price'] <= max_price]
    
    return jsonify({
        "products": filtered,
        "count": len(filtered),
        "timestamp": datetime.now().isoformat()
    })

@app.route('/api/v1/products')
def api_v1_products():
    """Product list API v1 (versioned)"""
    return jsonify({
        "version": "v1",
        "products": PRODUCTS,
        "count": len(PRODUCTS)
    })

@app.route('/api/products/<int:product_id>')
def api_product_detail(product_id):
    """Product detail API"""
    product = next((p for p in PRODUCTS if p['id'] == product_id), None)
    
    if not product:
        return jsonify({"error": "Product not found"}), 404
    
    return jsonify({
        "product": product,
        "timestamp": datetime.now().isoformat()
    })

# ===========================================
# additional pages (to enrich the link structure)
# ===========================================

@app.route('/blog')
def blog():
    """Blog list"""
    html = BASE_TEMPLATE.replace('{% block content %}', """
        <h1>Blog</h1>
        <div class="blog-list">
            <article>
                <h2><a href="/blog/1">Getting Started with DDoS Defense</a></h2>
                <p class="meta">Posted on 2025-02-15</p>
                <p>Learn the basics of DDoS attack types and defense strategies...</p>
            </article>
            <article>
                <h2><a href="/blog/2">Understanding L7 Application Attacks</a></h2>
                <p class="meta">Posted on 2025-02-10</p>
                <p>Deep dive into application layer attacks and how to detect them...</p>
            </article>
            <article>
                <h2><a href="/blog/3">Snort IPS Configuration Guide</a></h2>
                <p class="meta">Posted on 2025-02-05</p>
                <p>Step-by-step guide to configure Snort for L7 attack detection...</p>
            </article>
        </div>
        <p><a href="/">Back to Home</a></p>
    """).replace('{% endblock %}', '')
    return html.replace('{{ title }}', 'Blog')

@app.route('/blog/<int:post_id>')
def blog_post(post_id):
    """Blog post detail"""
    titles = {
        1: "Getting Started with DDoS Defense",
        2: "Understanding L7 Application Attacks",
        3: "Snort IPS Configuration Guide"
    }
    
    title = titles.get(post_id, "Blog Post")
    
    html = BASE_TEMPLATE.replace('{% block content %}', f"""
        <nav class="breadcrumb">
            <a href="/">Home</a> &gt; 
            <a href="/blog">Blog</a> &gt; 
            {title}
        </nav>
        <article>
            <h1>{title}</h1>
            <p class="meta">Posted on 2025-02-{20-post_id:02d}</p>
            <p>Lorem ipsum dolor sit amet, consectetur adipiscing elit. This is a sample blog post for testing purposes.</p>
            <p>The content includes multiple paragraphs, links, and other HTML elements to simulate a real blog post.</p>
            <p><a href="/blog">Back to Blog</a> | <a href="/">Home</a></p>
        </article>
    """).replace('{% endblock %}', '')
    return html.replace('{{ title }}', title)

@app.route('/faq')
def faq():
    """FAQ page"""
    html = BASE_TEMPLATE.replace('{% block content %}', """
        <h1>Frequently Asked Questions</h1>
        <dl class="faq">
            <dt>What is this website for?</dt>
            <dd>This is a test environment for DDoS defense research and Snort IPS validation.</dd>
            
            <dt>How can I search for products?</dt>
            <dd>Use the <a href="/search">search page</a> or visit our <a href="/products">products page</a>.</dd>
            
            <dt>Do you have an API?</dt>
            <dd>Yes! Check out <a href="/api/health">/api/health</a> and <a href="/api/products">/api/products</a>.</dd>
        </dl>
        <p><a href="/">Back to Home</a></p>
    """).replace('{% endblock %}', '')
    return html.replace('{{ title }}', 'FAQ')

@app.route('/terms')
def terms():
    """Terms of service"""
    html = BASE_TEMPLATE.replace('{% block content %}', """
        <h1>Terms of Service</h1>
        <p>Last updated: 2025-02-17</p>
        <h2>1. Acceptance of Terms</h2>
        <p>By accessing this test website, you agree to these terms...</p>
        <h2>2. Use of Service</h2>
        <p>This service is provided for research and testing purposes only...</p>
        <p><a href="/">Back to Home</a></p>
    """).replace('{% endblock %}', '')
    return html.replace('{{ title }}', 'Terms of Service')

@app.route('/privacy')
def privacy():
    """Privacy policy"""
    html = BASE_TEMPLATE.replace('{% block content %}', """
        <h1>Privacy Policy</h1>
        <p>Last updated: 2025-02-17</p>
        <h2>Information We Collect</h2>
        <p>This is a test environment. No real personal data is collected...</p>
        <h2>How We Use Your Information</h2>
        <p>For research and testing purposes only...</p>
        <p><a href="/">Back to Home</a></p>
    """).replace('{% endblock %}', '')
    return html.replace('{{ title }}', 'Privacy Policy')

# ===========================================
# static files (dummy)
# ===========================================

@app.route('/static/style.css')
def static_css():
    """CSS file"""
    css = """
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif; 
           line-height: 1.6; color: #333; }
    .container { max-width: 1200px; margin: 0 auto; padding: 0 20px; }
    header { background: #2c3e50; color: white; padding: 1rem 0; margin-bottom: 2rem; }
    header .container { display: flex; justify-content: space-between; align-items: center; }
    .logo { height: 40px; }
    nav a { color: white; text-decoration: none; margin-left: 1.5rem; }
    nav a:hover { text-decoration: underline; }
    main { min-height: 60vh; }
    h1 { color: #2c3e50; margin-bottom: 1rem; }
    h2 { color: #34495e; margin: 1.5rem 0 1rem; }
    .feature-grid, .product-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); 
                                    gap: 1.5rem; margin: 2rem 0; }
    .feature-card, .product-card { border: 1px solid #ddd; padding: 1.5rem; border-radius: 8px; }
    .feature-card:hover, .product-card:hover { box-shadow: 0 4px 8px rgba(0,0,0,0.1); }
    .product-card img { width: 100%; height: 200px; object-fit: cover; margin-bottom: 1rem; }
    .price { font-size: 1.5rem; color: #e74c3c; font-weight: bold; }
    .form-group { margin-bottom: 1.5rem; }
    label { display: block; margin-bottom: 0.5rem; font-weight: bold; }
    input, textarea, select { width: 100%; padding: 0.75rem; border: 1px solid #ddd; border-radius: 4px; }
    button { background: #3498db; color: white; border: none; padding: 0.75rem 2rem; 
             border-radius: 4px; cursor: pointer; font-size: 1rem; }
    button:hover { background: #2980b9; }
    .success-message { background: #d4edda; border: 1px solid #c3e6cb; 
                       padding: 1.5rem; border-radius: 4px; margin: 2rem 0; }
    footer { background: #2c3e50; color: white; text-align: center; 
             padding: 2rem 0; margin-top: 4rem; }
    .breadcrumb { margin-bottom: 1rem; color: #666; }
    .search-box { margin: 2rem 0; }
    .search-box input { display: inline-block; width: 70%; }
    .search-box button { display: inline-block; width: 25%; margin-left: 2%; }
    a { color: #3498db; text-decoration: none; }
    a:hover { text-decoration: underline; }
    """
    return css, 200, {'Content-Type': 'text/css'}

@app.route('/static/app.js')
def static_js():
    """JavaScript file"""
    js = """
    console.log('Test Site Loaded');
    console.log('Version: 1.0.0');
    
    // simple analytics code (dummy)
    document.addEventListener('DOMContentLoaded', function() {
        console.log('Page:', window.location.pathname);
        console.log('Timestamp:', new Date().toISOString());
    });
    """
    return js, 200, {'Content-Type': 'application/javascript'}

@app.route('/static/logo.png')
@app.route('/static/product-<int:pid>.png')
def static_image(pid=None):
    """Image file (1x1 transparent PNG)"""
    # a real 1x1 PNG (43 bytes)
    png_data = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
    )
    return png_data, 200, {'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=3600'}

@app.route('/favicon.ico')
def favicon():
    """Favicon"""
    png_data = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
    )
    return png_data, 200, {'Content-Type': 'image/x-icon'}

@app.route('/robots.txt')
def robots():
    """robots.txt"""
    return """User-agent: *
Allow: /
Sitemap: http://testserver.local/sitemap.xml
""", 200, {'Content-Type': 'text/plain'}

@app.route('/sitemap.xml')
def sitemap():
    """Sitemap"""
    return """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://testserver.local/</loc></url>
  <url><loc>http://testserver.local/about</loc></url>
  <url><loc>http://testserver.local/products</loc></url>
  <url><loc>http://testserver.local/search</loc></url>
  <url><loc>http://testserver.local/contact</loc></url>
</urlset>
""", 200, {'Content-Type': 'application/xml'}

# ===========================================
# 404 handler
# ===========================================

@app.errorhandler(404)
def not_found(e):
    """404 page"""
    html = BASE_TEMPLATE.replace('{% block content %}', """
        <h1>404 - Page Not Found</h1>
        <p>The page you're looking for doesn't exist.</p>
        <p>Try these instead:</p>
        <ul>
            <li><a href="/">Home</a></li>
            <li><a href="/products">Products</a></li>
            <li><a href="/search">Search</a></li>
        </ul>
    """).replace('{% endblock %}', '')
    return html.replace('{{ title }}', '404 Not Found'), 404

# ===========================================
# run the server
# ===========================================

if __name__ == '__main__':
    print("\n" + "="*70)
    print("Complete Test Server for Snort False Positive Validation")
    print("="*70)
    print("\n[Features]")
    print("  ✓ Homepage with navigation")
    print("  ✓ Product catalog (10 products)")
    print("  ✓ Search functionality (/search?q=<query>)")
    print("  ✓ Contact form (POST /contact)")
    print("  ✓ File upload (POST /upload)")
    print("  ✓ API endpoints (/api/health, /api/products, etc.)")
    print("  ✓ Blog, FAQ, Terms, Privacy pages")
    print("  ✓ CSS, JS, images, favicon, robots.txt")
    print("\n[Endpoints Count]")
    print("  - HTML Pages: 20+")
    print("  - API Endpoints: 5")
    print("  - Static Files: 5")
    print("\n[Server Info]")
    print("  - Host: 0.0.0.0 (accessible from network)")
    print("  - Port: 80 (requires sudo)")
    print("  - Debug: False (production-like)")
    print("\n[Starting Server...]")
    print("="*70 + "\n")
    
    # uses port 80 (needs root privileges)
    # to change the port: port=8080
    try:
        app.run(host='0.0.0.0', port=80, debug=False, threaded=True)
    except PermissionError:
        print("\n[ERROR] Port 80 requires sudo privileges!")
        print("Run with: sudo python3 complete_test_server.py")
        print("\nOr change port to 8080 (no sudo needed):")
        print("  app.run(host='0.0.0.0', port=8080, debug=False)")