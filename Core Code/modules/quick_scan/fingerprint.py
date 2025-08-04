"""
YunseeScan Tools - Fingerprint Detector Module (Quick Scan Phase)

This module implements comprehensive fingerprinting for web applications,
including framework detection, CMS identification, server software detection,
and technology stack analysis.
"""

import asyncio
import re
import time
import hashlib
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, urljoin
import json

# Import rich for progress bars
try:
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn
    from rich.console import Console
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

# Import local modules
try:
    from core.logger import get_logger
    from core.exceptions import YunseeScanException
    from utils.http_client import HTTPClient
    from utils.url_parser import URLParser
except ImportError:
    # Fallback for direct execution
    import logging
    get_logger = lambda: logging.getLogger(__name__)


class FingerprintDetector:
    """
    Comprehensive fingerprint detection module for quick scan phase.

    This module detects:
    - Web frameworks (Django, Flask, Laravel, etc.)
    - Content Management Systems (WordPress, Joomla, Drupal, etc.)
    - Server software (Apache, Nginx, IIS, etc.)
    - Technology stacks (PHP, Python, Node.js, etc.)
    - JavaScript libraries and frameworks
    """

    # Enhanced Web framework signatures (based on Wappalyzer patterns)
    FRAMEWORK_SIGNATURES = {
        'Django': {
            'headers': ['X-Django-Version'],
            'cookies': ['django_session', 'csrftoken', 'sessionid'],
            'paths': ['/admin/', '/static/admin/', '/django_admin/'],
            'content': [r'django', r'csrf_token', r'csrfmiddlewaretoken', r'__admin_media_prefix__'],
            'meta': ['django.contrib', 'generator'],
            'html': [r'<input[^>]+name=["\']csrfmiddlewaretoken["\']', r'django-admin'],
            'scripts': [r'/admin/js/', r'/static/admin/js/'],
            'version_regex': r'Django[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Flask': {
            'headers': ['Server'],
            'cookies': ['session', 'flask-session'],
            'paths': ['/static/', '/_debug_toolbar/'],
            'content': [r'flask', r'werkzeug', r'jinja2'],
            'errors': ['werkzeug debugger', 'Werkzeug Debugger'],
            'html': [r'Werkzeug', r'Flask'],
            'version_regex': r'Flask[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Laravel': {
            'headers': ['X-Powered-By'],
            'cookies': ['laravel_session', 'XSRF-TOKEN', 'laravel_token'],
            'paths': ['/public/', '/storage/', '/vendor/'],
            'content': [r'laravel', r'blade', r'@csrf', r'@yield'],
            'meta': ['csrf-token', 'generator'],
            'html': [r'Laravel', r'@csrf', r'laravel_session'],
            'scripts': [r'/js/app\.js', r'/mix-manifest\.json'],
            'version_regex': r'Laravel[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Spring Boot': {
            'headers': ['X-Application-Context', 'X-Spring-Boot'],
            'paths': ['/actuator/', '/health', '/info', '/metrics'],
            'content': [r'spring', r'springframework', r'spring-boot'],
            'errors': ['Whitelabel Error Page', 'Spring Boot'],
            'html': [r'Spring', r'springframework'],
            'version_regex': r'Spring[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Express.js': {
            'headers': ['X-Powered-By'],
            'content': [r'express', r'node\.js', r'nodejs'],
            'errors': ['Cannot GET', 'Express'],
            'html': [r'Express', r'Node\.js'],
            'version_regex': r'Express[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'ASP.NET': {
            'headers': ['X-AspNet-Version', 'X-AspNetMvc-Version', 'Server'],
            'cookies': ['ASP.NET_SessionId', '__RequestVerificationToken', 'ASPSESSIONID'],
            'paths': ['/App_Data/', '/bin/', '/App_Code/'],
            'content': [r'asp\.net', r'viewstate', r'__doPostBack', r'WebResource\.axd'],
            'extensions': ['.aspx', '.ashx', '.asmx'],
            'html': [r'__VIEWSTATE', r'__EVENTVALIDATION', r'asp\.net'],
            'scripts': [r'WebResource\.axd', r'ScriptResource\.axd'],
            'version_regex': r'ASP\.NET[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Ruby on Rails': {
            'headers': ['X-Runtime', 'X-Rails-Version'],
            'cookies': ['_session_id', '_rails_session'],
            'content': [r'rails', r'ruby', r'authenticity_token'],
            'meta': ['csrf-param', 'csrf-token'],
            'html': [r'Rails', r'authenticity_token'],
            'scripts': [r'/assets/', r'rails\.js'],
            'version_regex': r'Rails[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'React': {
            'content': [r'react', r'__REACT_DEVTOOLS_GLOBAL_HOOK__'],
            'html': [r'data-reactroot', r'react-dom', r'_reactInternalInstance'],
            'scripts': [r'react\.js', r'react\.min\.js', r'react-dom'],
            'version_regex': r'React[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Vue.js': {
            'content': [r'vue\.js', r'vue\.min\.js', r'__vue__'],
            'html': [r'v-if', r'v-for', r'v-model', r'data-v-'],
            'scripts': [r'vue\.js', r'vue\.min\.js'],
            'version_regex': r'Vue[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Angular': {
            'content': [r'angular', r'ng-app', r'ng-controller'],
            'html': [r'ng-app', r'ng-controller', r'ng-repeat', r'data-ng-'],
            'scripts': [r'angular\.js', r'angular\.min\.js'],
            'version_regex': r'Angular[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Next.js': {
            'content': [r'next\.js', r'__NEXT_DATA__', r'_next/static'],
            'html': [r'__NEXT_DATA__', r'_next/static'],
            'scripts': [r'_next/static/', r'next\.js'],
            'version_regex': r'Next\.js[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Nuxt.js': {
            'content': [r'nuxt', r'__NUXT__'],
            'html': [r'__NUXT__', r'nuxt'],
            'scripts': [r'nuxt\.js', r'_nuxt/'],
            'version_regex': r'Nuxt[/\s](\d+\.\d+(?:\.\d+)?)'
        },

        # PHP Frameworks
        'CodeIgniter': {
            'content': [r'codeigniter', r'CI_Controller', r'system/core'],
            'html': [r'CodeIgniter', r'CI_Controller'],
            'paths': ['/system/', '/application/'],
            'cookies': ['ci_session'],
            'version_regex': r'CodeIgniter[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Symfony': {
            'content': [r'symfony', r'Symfony\\\\', r'_sf2_'],
            'html': [r'Symfony', r'_sf2_'],
            'paths': ['/app/', '/web/', '/var/'],
            'headers': ['X-Symfony-Version'],
            'version_regex': r'Symfony[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'CakePHP': {
            'content': [r'cakephp', r'CakePHP', r'cake\\\\'],
            'html': [r'CakePHP', r'cake/'],
            'paths': ['/cake/', '/app/'],
            'version_regex': r'CakePHP[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Zend Framework': {
            'content': [r'zend', r'Zend_', r'zendframework'],
            'html': [r'Zend', r'Zend_'],
            'paths': ['/library/Zend/', '/vendor/zendframework/'],
            'version_regex': r'Zend[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Yii': {
            'content': [r'yii', r'Yii::', r'yiiframework'],
            'html': [r'Yii', r'yii-'],
            'paths': ['/framework/', '/protected/'],
            'version_regex': r'Yii[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Phalcon': {
            'content': [r'phalcon', r'Phalcon\\\\'],
            'html': [r'Phalcon'],
            'headers': ['X-Powered-By'],
            'version_regex': r'Phalcon[/\s](\d+\.\d+(?:\.\d+)?)'
        },

        # Java Frameworks
        'Struts': {
            'content': [r'struts', r'org\.apache\.struts', r'struts2'],
            'html': [r'Struts', r'struts-'],
            'paths': ['/struts/', '/WEB-INF/'],
            'extensions': ['.action', '.do'],
            'version_regex': r'Struts[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'JSF': {
            'content': [r'jsf', r'javax\.faces', r'primefaces'],
            'html': [r'javax\.faces', r'jsf'],
            'paths': ['/javax.faces.resource/'],
            'version_regex': r'JSF[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Hibernate': {
            'content': [r'hibernate', r'org\.hibernate'],
            'html': [r'Hibernate'],
            'version_regex': r'Hibernate[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Apache Wicket': {
            'content': [r'wicket', r'org\.apache\.wicket'],
            'html': [r'Wicket', r'wicket-'],
            'version_regex': r'Wicket[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Play Framework': {
            'content': [r'play framework', r'play\.api'],
            'html': [r'Play Framework'],
            'headers': ['X-Play-Version'],
            'version_regex': r'Play[/\s](\d+\.\d+(?:\.\d+)?)'
        },

        # Node.js Frameworks
        'Koa': {
            'headers': ['X-Powered-By'],
            'content': [r'koa', r'koajs'],
            'html': [r'Koa'],
            'version_regex': r'Koa[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Hapi': {
            'headers': ['Server'],
            'content': [r'hapi', r'hapijs'],
            'html': [r'Hapi'],
            'version_regex': r'Hapi[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Fastify': {
            'headers': ['X-Powered-By'],
            'content': [r'fastify'],
            'html': [r'Fastify'],
            'version_regex': r'Fastify[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'NestJS': {
            'content': [r'nestjs', r'@nestjs'],
            'html': [r'NestJS', r'nest-'],
            'version_regex': r'NestJS[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Meteor': {
            'content': [r'meteor', r'__meteor_runtime_config__'],
            'html': [r'Meteor', r'__meteor_runtime_config__'],
            'scripts': [r'meteor'],
            'version_regex': r'Meteor[/\s](\d+\.\d+(?:\.\d+)?)'
        },

        # Python Frameworks (additional)
        'FastAPI': {
            'content': [r'fastapi', r'FastAPI'],
            'html': [r'FastAPI'],
            'headers': ['Server'],
            'version_regex': r'FastAPI[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Tornado': {
            'headers': ['Server'],
            'content': [r'tornado'],
            'html': [r'Tornado'],
            'version_regex': r'Tornado[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Pyramid': {
            'content': [r'pyramid', r'pylons'],
            'html': [r'Pyramid'],
            'version_regex': r'Pyramid[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Bottle': {
            'content': [r'bottle', r'bottlepy'],
            'html': [r'Bottle'],
            'version_regex': r'Bottle[/\s](\d+\.\d+(?:\.\d+)?)'
        }
    }

    # Enhanced CMS signatures (based on Wappalyzer patterns)
    CMS_SIGNATURES = {
        'WordPress': {
            'paths': ['/wp-admin/', '/wp-content/', '/wp-includes/', '/wp-login.php', '/wp-json/'],
            'content': [r'wp-content', r'wordpress', r'wp-admin', r'/wp-json/', r'wp_nonce'],
            'meta': ['generator'],
            'files': ['readme.html', 'license.txt', 'wp-config.php'],
            'html': [r'wp-content', r'wp-includes', r'wordpress'],
            'scripts': [r'/wp-content/', r'/wp-includes/'],
            'cookies': ['wordpress_', 'wp-'],
            'headers': ['X-Pingback'],
            'version_regex': r'WordPress[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Joomla': {
            'paths': ['/administrator/', '/components/', '/modules/', '/templates/', '/media/'],
            'content': [r'joomla', r'com_content', r'option=com_', r'Joomla!'],
            'meta': ['generator'],
            'files': ['README.txt', 'htaccess.txt'],
            'html': [r'Joomla!', r'com_content', r'/media/system/'],
            'scripts': [r'/media/system/', r'/templates/'],
            'version_regex': r'Joomla![/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Drupal': {
            'paths': ['/sites/', '/modules/', '/themes/', '/core/', '/misc/'],
            'content': [r'drupal', r'sites/default', r'Drupal\.settings'],
            'meta': ['generator'],
            'files': ['CHANGELOG.txt', 'COPYRIGHT.txt', 'INSTALL.txt'],
            'html': [r'Drupal\.settings', r'/sites/default/', r'/misc/'],
            'scripts': [r'/misc/', r'/sites/all/'],
            'cookies': ['SESS', 'SSESS'],
            'version_regex': r'Drupal[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Magento': {
            'paths': ['/app/', '/skin/', '/js/mage/', '/downloader/', '/media/'],
            'content': [r'magento', r'mage/cookies', r'Mage\.Cookies'],
            'cookies': ['frontend', 'adminhtml'],
            'html': [r'Mage\.Cookies', r'/skin/frontend/', r'/js/mage/'],
            'scripts': [r'/js/mage/', r'/skin/frontend/'],
            'version_regex': r'Magento[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'PrestaShop': {
            'paths': ['/admin-dev/', '/classes/', '/controllers/', '/themes/'],
            'content': [r'prestashop', r'ps_version', r'PrestaShop'],
            'cookies': ['PrestaShop'],
            'html': [r'PrestaShop', r'/themes/'],
            'scripts': [r'/themes/', r'/js/'],
            'version_regex': r'PrestaShop[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Shopify': {
            'content': [r'shopify', r'cdn\.shopify\.com', r'Shopify\.theme'],
            'headers': ['X-Shopify-Stage', 'X-Shopify-Shop'],
            'paths': ['/cart', '/checkout', '/admin'],
            'html': [r'Shopify\.theme', r'cdn\.shopify\.com'],
            'scripts': [r'cdn\.shopify\.com'],
            'version_regex': r'Shopify[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'TYPO3': {
            'content': [r'typo3', r'TYPO3', r'typo3conf'],
            'paths': ['/typo3/', '/typo3conf/', '/fileadmin/'],
            'meta': ['generator'],
            'html': [r'TYPO3', r'/typo3conf/'],
            'scripts': [r'/typo3/'],
            'version_regex': r'TYPO3[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'OpenCart': {
            'content': [r'opencart', r'OpenCart', r'catalog/view/'],
            'paths': ['/admin/', '/catalog/', '/system/'],
            'cookies': ['OCSESSID'],
            'html': [r'OpenCart', r'catalog/view/'],
            'version_regex': r'OpenCart[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Concrete5': {
            'content': [r'concrete5', r'Concrete5', r'/concrete/'],
            'paths': ['/concrete/', '/packages/'],
            'meta': ['generator'],
            'html': [r'Concrete5', r'/concrete/'],
            'version_regex': r'concrete5[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Ghost': {
            'content': [r'ghost', r'Ghost', r'/ghost/'],
            'paths': ['/ghost/', '/content/'],
            'meta': ['generator'],
            'html': [r'Ghost', r'/assets/'],
            'version_regex': r'Ghost[/\s](\d+\.\d+(?:\.\d+)?)'
        },

        # CTF常见CMS和博客框架 (增强版)
        'WordPress': {
            'html': [r'wp-content', r'wp-includes', r'wp-admin', r'wordpress', r'wp-json'],
            'content': [r'wp-content', r'wp-includes', r'wp-json', r'wp-admin', r'wp-login'],
            'paths': ['/wp-content/', '/wp-includes/', '/wp-admin/', '/wp-json/', '/wp-login.php'],
            'meta': ['generator'],
            'scripts': [r'wp-content', r'wp-includes', r'wp-admin'],
            'headers': ['X-Powered-By'],
            'cookies': ['wordpress_', 'wp-', 'PHPSESSID'],
            'files': ['wp-config.php', 'wp-login.php', 'xmlrpc.php'],
            'errors': ['WordPress database error', 'wp-config.php'],
            'version_regex': r'WordPress[/\s](\d+\.\d+(?:\.\d+)?)',
            'api_endpoints': ['/wp-json/wp/v2/', '/wp-admin/admin-ajax.php']
        },
        'Joomla': {
            'html': [r'joomla', r'com_content', r'option=com_', r'administrator/index\.php'],
            'content': [r'joomla', r'com_content', r'administrator/index.php', r'joomla!'],
            'paths': ['/administrator/', '/components/', '/modules/', '/templates/', '/media/'],
            'meta': ['generator'],
            'scripts': [r'media/system', r'templates/', r'administrator/'],
            'cookies': ['joomla_', 'PHPSESSID'],
            'files': ['configuration.php', 'htaccess.txt', 'web.config.txt'],
            'errors': ['Joomla! Error', 'JError'],
            'version_regex': r'Joomla!?[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Drupal': {
            'html': [r'drupal', r'sites/default', r'sites/all', r'misc/drupal'],
            'content': [r'drupal', r'sites/default', r'misc/drupal', r'powered by drupal'],
            'paths': ['/sites/', '/modules/', '/themes/', '/misc/', '/includes/'],
            'meta': ['generator'],
            'scripts': [r'misc/drupal', r'sites/all', r'modules/'],
            'headers': ['X-Drupal-Cache', 'X-Generator'],
            'cookies': ['SESS', 'SSESS'],
            'files': ['CHANGELOG.txt', 'INSTALL.txt', 'cron.php'],
            'errors': ['Drupal error', 'drupal_'],
            'version_regex': r'Drupal[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'phpBB': {
            'html': [r'phpbb', r'viewforum\.php', r'viewtopic\.php', r'ucp\.php'],
            'content': [r'phpbb', r'powered by phpbb', r'viewforum.php', r'viewtopic.php'],
            'paths': ['/phpBB/', '/forum/', '/board/', '/styles/'],
            'scripts': [r'phpbb', r'styles/'],
            'cookies': ['phpbb', '_sid'],
            'files': ['viewforum.php', 'viewtopic.php', 'memberlist.php', 'ucp.php'],
            'errors': ['phpBB Error', 'General Error'],
            'version_regex': r'phpBB[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'MediaWiki': {
            'html': [r'mediawiki', r'wikitext', r'mw-', r'Special:'],
            'content': [r'mediawiki', r'powered by mediawiki', r'Special:', r'wikitext'],
            'paths': ['/wiki/', '/w/', '/skins/', '/extensions/', '/api.php'],
            'meta': ['generator'],
            'scripts': [r'load\.php', r'mediawiki', r'skins/'],
            'files': ['api.php', 'index.php?title=', 'opensearch_desc.php'],
            'errors': ['MediaWiki Error', 'wfDebug'],
            'version_regex': r'MediaWiki[/\s](\d+\.\d+(?:\.\d+)?)'
        },

        # 更多CTF常见CMS
        'DokuWiki': {
            'html': [r'dokuwiki', r'doku\.php', r'lib/exe/'],
            'content': [r'dokuwiki', r'driven by dokuwiki', r'doku.php'],
            'paths': ['/doku.php', '/lib/', '/data/', '/conf/'],
            'scripts': [r'lib/exe', r'lib/scripts'],
            'files': ['doku.php', 'feed.php', 'lib/exe/css.php'],
            'cookies': ['DokuWiki'],
            'errors': ['DokuWiki Error'],
            'version_regex': r'DokuWiki[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'TikiWiki': {
            'html': [r'tikiwiki', r'tiki-', r'poweredby.*tiki'],
            'content': [r'tikiwiki', r'powered by tiki', r'tiki-index.php'],
            'paths': ['/tiki-', '/lib/', '/templates/'],
            'scripts': [r'tiki', r'lib/'],
            'files': ['tiki-index.php', 'tiki-login.php', 'tiki-admin.php'],
            'cookies': ['tiki-'],
            'errors': ['Tiki Error'],
            'version_regex': r'Tiki[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Moodle': {
            'html': [r'moodle', r'course/view\.php', r'theme/'],
            'content': [r'moodle', r'powered by moodle', r'course/view.php'],
            'paths': ['/course/', '/mod/', '/theme/', '/lib/'],
            'meta': ['generator'],
            'scripts': [r'lib/javascript', r'theme/'],
            'cookies': ['MoodleSession', 'MOODLEID_'],
            'files': ['config.php', 'version.php', 'course/view.php'],
            'errors': ['Moodle Error', 'moodle_'],
            'version_regex': r'Moodle[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'osCommerce': {
            'html': [r'oscommerce', r'product_info\.php', r'shopping_cart\.php'],
            'content': [r'oscommerce', r'powered by oscommerce', r'product_info.php'],
            'paths': ['/catalog/', '/admin/', '/includes/'],
            'scripts': [r'includes/'],
            'files': ['product_info.php', 'shopping_cart.php', 'checkout_process.php'],
            'cookies': ['osCsid'],
            'errors': ['osCommerce Error'],
            'version_regex': r'osCommerce[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Zen Cart': {
            'html': [r'zen.cart', r'zencart', r'main_page='],
            'content': [r'zen cart', r'powered by zen cart', r'main_page='],
            'paths': ['/includes/', '/admin/', '/editors/'],
            'files': ['index.php?main_page=', 'shopping_cart.php'],
            'cookies': ['zenid'],
            'errors': ['Zen Cart Error'],
            'version_regex': r'Zen Cart[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'SugarCRM': {
            'html': [r'sugarcrm', r'sugar_', r'SugarCRM'],
            'content': [r'sugarcrm', r'powered by sugarcrm', r'sugar_'],
            'paths': ['/modules/', '/themes/', '/include/'],
            'scripts': [r'include/javascript', r'modules/'],
            'cookies': ['sugar_', 'PHPSESSID'],
            'files': ['index.php?module=', 'soap.php'],
            'errors': ['SugarCRM Error'],
            'version_regex': r'SugarCRM[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'vBulletin': {
            'html': [r'vbulletin', r'showthread\.php', r'forumdisplay\.php'],
            'content': [r'vbulletin', r'powered by vbulletin', r'showthread.php'],
            'paths': ['/forum/', '/admincp/', '/clientscript/'],
            'scripts': [r'clientscript', r'forum/'],
            'cookies': ['bb_', 'vbulletin_'],
            'files': ['showthread.php', 'forumdisplay.php', 'memberlist.php'],
            'errors': ['vBulletin Error'],
            'version_regex': r'vBulletin[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'MyBB': {
            'html': [r'mybb', r'showthread\.php', r'member\.php'],
            'content': [r'mybb', r'powered by mybb', r'showthread.php'],
            'paths': ['/inc/', '/admin/', '/jscripts/'],
            'scripts': [r'jscripts', r'inc/'],
            'cookies': ['mybb', 'sid'],
            'files': ['showthread.php', 'member.php', 'search.php'],
            'errors': ['MyBB Error'],
            'version_regex': r'MyBB[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'SMF': {
            'html': [r'simple machines', r'smf', r'index\.php\?board='],
            'content': [r'simple machines forum', r'powered by smf', r'index.php?board='],
            'paths': ['/Themes/', '/Sources/', '/Packages/'],
            'scripts': [r'Themes/', r'Sources/'],
            'cookies': ['SMF', 'PHPSESSID'],
            'files': ['index.php?board=', 'index.php?topic=', 'SSI.php'],
            'errors': ['SMF Error'],
            'version_regex': r'SMF[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Concrete5': {
            'html': [r'concrete5', r'ccm_', r'concrete/'],
            'content': [r'concrete5', r'powered by concrete5', r'concrete/'],
            'paths': ['/concrete/', '/packages/', '/files/'],
            'scripts': [r'concrete/js', r'concrete/'],
            'meta': ['generator'],
            'cookies': ['CONCRETE5'],
            'errors': ['concrete5 Error'],
            'version_regex': r'concrete5[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'TYPO3': {
            'html': [r'typo3', r'typo3conf', r'typo3/'],
            'content': [r'typo3', r'powered by typo3', r'typo3conf'],
            'paths': ['/typo3/', '/typo3conf/', '/fileadmin/', '/typo3temp/'],
            'meta': ['generator'],
            'scripts': [r'typo3/', r'typo3conf/'],
            'cookies': ['fe_typo_user', 'be_typo_user'],
            'errors': ['TYPO3 Error'],
            'version_regex': r'TYPO3[/\s](\d+\.\d+(?:\.\d+)?)'
        },

        # CTF特殊应用
        'WebGoat': {
            'html': [r'webgoat', r'WebGoat'],
            'content': [r'webgoat', r'OWASP WebGoat'],
            'paths': ['/WebGoat/', '/attack', '/lesson/'],
            'scripts': [r'webgoat'],
            'errors': ['WebGoat Error'],
            'version_regex': r'WebGoat[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'DVWA': {
            'html': [r'dvwa', r'Damn Vulnerable Web Application'],
            'content': [r'dvwa', r'damn vulnerable web application'],
            'paths': ['/dvwa/', '/vulnerabilities/', '/setup.php'],
            'files': ['setup.php', 'login.php'],
            'cookies': ['DVWA', 'PHPSESSID'],
            'errors': ['DVWA Error'],
            'version_regex': r'DVWA[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'bWAPP': {
            'html': [r'bwapp', r'bee-box'],
            'content': [r'bwapp', r'buggy web application'],
            'paths': ['/bWAPP/', '/passwords/', '/documents/'],
            'files': ['login.php', 'portal.php'],
            'cookies': ['PHPSESSID'],
            'errors': ['bWAPP Error'],
            'version_regex': r'bWAPP[/\s](\d+\.\d+(?:\.\d+)?)'
        }
    }

    # Server software patterns
    SERVER_PATTERNS = {
        'Apache': [
            r'Apache[/\s](\d+\.\d+\.\d+)',
            r'Server:\s*Apache'
        ],
        'Nginx': [
            r'nginx[/\s](\d+\.\d+\.\d+)',
            r'Server:\s*nginx'
        ],
        'IIS': [
            r'Microsoft-IIS[/\s](\d+\.\d+)',
            r'Server:\s*Microsoft-IIS'
        ],
        'Cloudflare': [
            r'cloudflare',
            r'CF-RAY'
        ],
        'LiteSpeed': [
            r'LiteSpeed',
            r'Server:\s*LiteSpeed'
        ]
    }

    # Enhanced Technology stack indicators
    TECH_STACK_INDICATORS = {
        'PHP': {
            'headers': ['X-Powered-By', 'Server'],
            'cookies': ['PHPSESSID', 'PHPID'],
            'extensions': ['.php', '.php3', '.php4', '.php5', '.phtml'],
            'content': [r'php', r'<?php', r'<?='],
            'html': [r'\.php\?', r'\.php"', r'\.php\''],
            'errors': ['PHP Warning', 'PHP Error', 'PHP Fatal error'],
            'version_regex': r'PHP[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Python': {
            'headers': ['Server', 'X-Powered-By'],
            'content': [r'python', r'django', r'flask', r'wsgi'],
            'paths': ['/static/', '/__pycache__/', '/media/'],
            'html': [r'\.py"', r'\.py\''],
            'errors': ['Python', 'Traceback', 'ImportError'],
            'version_regex': r'Python[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Node.js': {
            'headers': ['X-Powered-By', 'Server'],
            'content': [r'node\.js', r'express', r'nodejs'],
            'paths': ['/node_modules/', '/npm/'],
            'html': [r'\.js"', r'\.js\''],
            'errors': ['ReferenceError', 'TypeError', 'SyntaxError'],
            'version_regex': r'Node\.js[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Java': {
            'headers': ['X-Powered-By', 'Server'],
            'content': [r'java', r'jsp', r'servlet', r'struts', r'spring'],
            'extensions': ['.jsp', '.do', '.action', '.jsf'],
            'paths': ['/WEB-INF/', '/META-INF/', '/classes/'],
            'html': [r'\.jsp"', r'\.do"', r'\.action"'],
            'errors': ['java.lang', 'Exception', 'NullPointerException'],
            'version_regex': r'Java[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'ASP.NET': {
            'headers': ['X-AspNet-Version', 'X-AspNetMvc-Version', 'Server'],
            'extensions': ['.aspx', '.ashx', '.asmx', '.axd'],
            'content': [r'asp\.net', r'__doPostBack', r'WebResource\.axd'],
            'html': [r'\.aspx"', r'\.ashx"', r'__VIEWSTATE'],
            'cookies': ['ASP.NET_SessionId', 'ASPSESSIONID'],
            'errors': ['Server Error', 'ASP.NET'],
            'version_regex': r'ASP\.NET[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Ruby': {
            'content': [r'ruby', r'rails', r'rack'],
            'headers': ['X-Runtime', 'Server'],
            'paths': ['/assets/', '/public/'],
            'html': [r'\.rb"', r'\.rb\''],
            'errors': ['Ruby', 'NoMethodError', 'NameError'],
            'version_regex': r'Ruby[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Go': {
            'headers': ['Server'],
            'content': [r'golang', r'go'],
            'html': [r'\.go"', r'\.go\''],
            'errors': ['panic:', 'runtime error'],
            'version_regex': r'Go[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Perl': {
            'headers': ['Server'],
            'content': [r'perl', r'cgi-bin'],
            'extensions': ['.pl', '.cgi'],
            'html': [r'\.pl"', r'\.cgi"'],
            'paths': ['/cgi-bin/'],
            'version_regex': r'Perl[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'C#': {
            'headers': ['X-AspNet-Version'],
            'content': [r'c#', r'csharp', r'\.net'],
            'extensions': ['.aspx', '.ashx'],
            'html': [r'\.aspx"', r'\.ashx"'],
            'version_regex': r'C#[/\s](\d+\.\d+(?:\.\d+)?)'
        },
        'Scala': {
            'content': [r'scala', r'akka'],
            'html': [r'Scala'],
            'version_regex': r'Scala[/\s](\d+\.\d+(?:\.\d+)?)'
        }
    }

    def __init__(self, config: Any, logger: Any, http_client: Any):
        """Initialize the FingerprintDetector."""
        self.config = config
        self.logger = logger
        self.http_client = http_client
        self.console = Console() if RICH_AVAILABLE else None

        # Configuration
        self.timeout = config.get("scan.timeout", 10)
        self.max_retries = config.get("scan.max_retries", 2)
        self.user_agent = config.get("http.user_agent", "YunseeScan/1.0")

    async def scan(self, target: str, show_progress: bool = True) -> Dict[str, Any]:
        """
        Perform comprehensive fingerprint detection.

        Args:
            target: Target URL
            show_progress: Whether to show progress bar

        Returns:
            Dictionary containing fingerprint results
        """
        start_time = time.time()

        try:
            self.logger.info(f"Starting fingerprint detection for {target}")

            # Normalize target URL
            if not target.startswith(('http://', 'https://')):
                target = f"http://{target}"

            # Perform fingerprinting
            results = await self._perform_fingerprinting(target, show_progress)

            duration = time.time() - start_time

            # Generate analysis
            analysis = self._generate_analysis(results)

            return {
                "target": target,
                "scan_duration": duration,
                "status": "completed",
                "results": results,
                "analysis": analysis
            }

        except Exception as e:
            self.logger.error(f"Fingerprint detection failed: {e}")
            return {
                "target": target,
                "scan_duration": time.time() - start_time,
                "status": "failed",
                "error": str(e),
                "results": {}
            }

    async def _perform_fingerprinting(self, target: str, show_progress: bool) -> Dict[str, Any]:
        """
        Perform the actual fingerprinting process.

        Args:
            target: Target URL
            show_progress: Whether to show progress

        Returns:
            Fingerprinting results
        """
        results = {
            'frameworks': [],
            'cms': [],
            'servers': [],
            'technologies': [],
            'javascript_libraries': [],
            'security_features': {},
            'response_analysis': {},
            'forms_detected': []
        }

        # Define fingerprinting tasks
        tasks = [
            "Fetching main page",
            "Analyzing headers",
            "Detecting frameworks",
            "Identifying CMS",
            "Checking common paths",
            "Analyzing JavaScript",
            "Security analysis"
        ]

        if show_progress and RICH_AVAILABLE:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                TimeElapsedColumn(),
                console=self.console
            ) as progress:
                task = progress.add_task("Fingerprinting...", total=len(tasks))

                # Fetch main page
                progress.update(task, description="Fetching main page...")
                main_response = await self._fetch_page(target)
                progress.update(task, advance=1)



                if main_response:
                    # Analyze headers
                    progress.update(task, description="Analyzing headers...")
                    header_analysis = self._analyze_headers(main_response)
                    results['response_analysis'].update(header_analysis)
                    progress.update(task, advance=1)

                    # Detect frameworks
                    progress.update(task, description="Detecting frameworks...")
                    frameworks = await self._detect_frameworks(target, main_response)
                    results['frameworks'] = frameworks
                    progress.update(task, advance=1)

                    # Identify CMS
                    progress.update(task, description="Identifying CMS...")
                    cms = await self._detect_cms(target, main_response)
                    results['cms'] = cms
                    progress.update(task, advance=1)

                    # Check common paths
                    progress.update(task, description="Checking common paths...")
                    path_analysis = await self._check_common_paths(target)
                    results['response_analysis']['path_analysis'] = path_analysis
                    progress.update(task, advance=1)

                    # Analyze JavaScript
                    progress.update(task, description="Analyzing JavaScript...")
                    js_libraries = await self._detect_javascript_libraries(main_response)
                    results['javascript_libraries'] = js_libraries
                    progress.update(task, advance=1)

                    # Security analysis
                    progress.update(task, description="Security analysis...")
                    security_features = self._analyze_security_features(main_response)
                    results['security_features'] = security_features
                    progress.update(task, advance=1)

                    # Form detection
                    progress.update(task, description="Detecting forms...")
                    forms_detected = self._detect_forms(main_response)
                    results['forms_detected'] = forms_detected
                    progress.update(task, advance=1)

                # Detect server software
                servers = self._detect_servers(main_response if main_response else {})
                results['servers'] = servers

                # Detect technology stack
                technologies = self._detect_technology_stack(main_response if main_response else {})
                results['technologies'] = technologies
        else:
            # Run without progress bar
            main_response = await self._fetch_page(target)

            if main_response:
                results['response_analysis'].update(self._analyze_headers(main_response))
                results['frameworks'] = await self._detect_frameworks(target, main_response)
                results['cms'] = await self._detect_cms(target, main_response)
                results['response_analysis']['path_analysis'] = await self._check_common_paths(target)
                results['javascript_libraries'] = await self._detect_javascript_libraries(main_response)
                results['security_features'] = self._analyze_security_features(main_response)
                results['forms_detected'] = self._detect_forms(main_response)

            results['servers'] = self._detect_servers(main_response if main_response else {})
            results['technologies'] = self._detect_technology_stack(main_response if main_response else {})

        return results

    async def _fetch_page(self, url: str) -> Optional[Dict[str, Any]]:
        """
        Fetch a web page and return response data.

        Args:
            url: URL to fetch

        Returns:
            Response data or None if failed
        """
        try:
            # Use async HTTP client
            response_data = await self.http_client.async_get(url)

            if response_data:
                # HTTP client already returns the data we need
                # Just limit content size if needed
                content = response_data.get('content', '')
                if len(content) > 50000:
                    response_data['content'] = content[:50000]

                return response_data

        except Exception as e:
            self.logger.debug(f"Failed to fetch {url}: {e}")

        return None

    def _analyze_headers(self, response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze HTTP headers for fingerprinting information.

        Args:
            response: Response data

        Returns:
            Header analysis results
        """
        headers = response.get('headers', {})

        analysis = {
            'server': headers.get('Server', 'Unknown'),
            'powered_by': headers.get('X-Powered-By', 'Unknown'),
            'framework_headers': {},
            'security_headers': {},
            'custom_headers': []
        }

        # Extract framework-specific headers
        framework_headers = [
            'X-Django-Version', 'X-AspNet-Version', 'X-AspNetMvc-Version',
            'X-Runtime', 'X-Application-Context'
        ]

        for header in framework_headers:
            if header in headers:
                analysis['framework_headers'][header] = headers[header]

        # Extract security headers
        security_headers = [
            'X-Frame-Options', 'X-XSS-Protection', 'X-Content-Type-Options',
            'Strict-Transport-Security', 'Content-Security-Policy',
            'X-Content-Security-Policy', 'Referrer-Policy'
        ]

        for header in security_headers:
            if header in headers:
                analysis['security_headers'][header] = headers[header]

        # Find custom headers (non-standard)
        standard_headers = {
            'server', 'date', 'content-type', 'content-length', 'connection',
            'cache-control', 'expires', 'last-modified', 'etag', 'accept-ranges',
            'vary', 'location', 'set-cookie', 'content-encoding'
        }

        for header, value in headers.items():
            if header.lower() not in standard_headers and header.startswith('X-'):
                analysis['custom_headers'].append({header: value})

        return analysis

    async def _detect_frameworks(self, target: str, response: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Enhanced web framework detection with improved confidence scoring.

        Args:
            target: Target URL
            response: Response data

        Returns:
            List of detected frameworks with accurate confidence scores
        """
        detected_frameworks = []
        headers = response.get('headers', {})
        content = response.get('content', '')
        content_lower = content.lower()

        # Framework detection results with detailed scoring
        framework_scores = {}

        for framework, signatures in self.FRAMEWORK_SIGNATURES.items():
            score_details = {
                'base_score': 0,
                'header_score': 0,
                'cookie_score': 0,
                'content_score': 0,
                'html_score': 0,
                'script_score': 0,
                'meta_score': 0,
                'path_score': 0,
                'error_score': 0,
                'version_score': 0,
                'evidence': [],
                'version': 'Unknown',
                'specificity_bonus': 0,
                'conflict_penalty': 0
            }

            # High-confidence header checks (framework-specific headers)
            if 'headers' in signatures:
                for header in signatures['headers']:
                    if header in headers:
                        header_value = headers[header]
                        if framework.lower() in header_value.lower():
                            score_details['header_score'] += 40  # Very specific
                            score_details['evidence'].append(f"Specific header: {header}={header_value}")
                        else:
                            score_details['header_score'] += 25  # Generic header
                            score_details['evidence'].append(f"Header: {header}={header_value}")

            # Framework-specific cookies
            if 'cookies' in signatures:
                set_cookie = headers.get('Set-Cookie', '')
                for cookie in signatures['cookies']:
                    if cookie.lower() in set_cookie.lower():
                        score_details['cookie_score'] += 30
                        score_details['evidence'].append(f"Framework cookie: {cookie}")

            # HTML patterns (high specificity)
            if 'html' in signatures:
                for pattern in signatures['html']:
                    matches = re.findall(pattern, content, re.IGNORECASE)
                    if matches:
                        # Multiple matches increase confidence
                        match_count = len(matches)
                        pattern_score = min(35 + (match_count - 1) * 5, 50)
                        score_details['html_score'] += pattern_score
                        score_details['evidence'].append(f"HTML pattern: {pattern} ({match_count} matches)")

            # Content patterns (medium specificity)
            if 'content' in signatures:
                for pattern in signatures['content']:
                    matches = re.findall(pattern, content, re.IGNORECASE)
                    if matches:
                        match_count = len(matches)
                        pattern_score = min(20 + (match_count - 1) * 3, 35)
                        score_details['content_score'] += pattern_score
                        score_details['evidence'].append(f"Content pattern: {pattern} ({match_count} matches)")

            # Script sources (high specificity)
            if 'scripts' in signatures:
                for script_pattern in signatures['scripts']:
                    matches = re.findall(script_pattern, content, re.IGNORECASE)
                    if matches:
                        match_count = len(matches)
                        script_score = min(30 + (match_count - 1) * 5, 45)
                        score_details['script_score'] += script_score
                        score_details['evidence'].append(f"Script pattern: {script_pattern} ({match_count} matches)")

            # Meta tags (medium specificity)
            if 'meta' in signatures:
                for meta in signatures['meta']:
                    meta_pattern = rf'<meta[^>]*name=["\']?{meta}["\']?[^>]*content=["\']?([^"\']*)["\']?'
                    matches = re.findall(meta_pattern, content, re.IGNORECASE)
                    if matches:
                        for match in matches:
                            if framework.lower() in match.lower():
                                score_details['meta_score'] += 35  # Framework name in meta content
                                score_details['evidence'].append(f"Meta tag: {meta}={match}")
                            else:
                                score_details['meta_score'] += 15
                                score_details['evidence'].append(f"Meta tag: {meta}")

            # Path references (low specificity)
            if 'paths' in signatures:
                for path in signatures['paths']:
                    if path.lower() in content_lower:
                        score_details['path_score'] += 8
                        score_details['evidence'].append(f"Path reference: {path}")

            # Error patterns (very high specificity)
            if 'errors' in signatures:
                for error in signatures['errors']:
                    if error.lower() in content_lower:
                        score_details['error_score'] += 50  # Errors are very specific
                        score_details['evidence'].append(f"Error pattern: {error}")

            # Version detection (bonus points)
            if 'version_regex' in signatures:
                version_match = re.search(signatures['version_regex'], content, re.IGNORECASE)
                if version_match:
                    score_details['version'] = version_match.group(1)
                    score_details['version_score'] += 15
                    score_details['evidence'].append(f"Version detected: {score_details['version']}")

            # Calculate total score
            total_score = (
                score_details['header_score'] +
                score_details['cookie_score'] +
                score_details['content_score'] +
                score_details['html_score'] +
                score_details['script_score'] +
                score_details['meta_score'] +
                score_details['path_score'] +
                score_details['error_score'] +
                score_details['version_score']
            )

            # Apply specificity bonus for multiple high-confidence indicators
            high_confidence_indicators = 0
            if score_details['header_score'] >= 25:
                high_confidence_indicators += 1
            if score_details['cookie_score'] >= 25:
                high_confidence_indicators += 1
            if score_details['html_score'] >= 30:
                high_confidence_indicators += 1
            if score_details['error_score'] >= 40:
                high_confidence_indicators += 1

            if high_confidence_indicators >= 2:
                score_details['specificity_bonus'] = 10 * high_confidence_indicators
                total_score += score_details['specificity_bonus']

            if total_score > 0:
                framework_scores[framework] = {
                    'score': total_score,
                    'details': score_details
                }

        # Post-processing: resolve conflicts and apply penalties
        framework_scores = self._resolve_framework_conflicts(framework_scores)

        # Convert to final results
        for framework, score_info in framework_scores.items():
            final_score = min(score_info['score'], 100)
            if final_score >= 25:  # Increased minimum threshold
                detected_frameworks.append({
                    'name': framework,
                    'version': score_info['details']['version'],
                    'confidence': final_score,
                    'evidence': score_info['details']['evidence'],
                    'category': 'Web Framework',
                    'score_breakdown': {
                        'header': score_info['details']['header_score'],
                        'cookie': score_info['details']['cookie_score'],
                        'content': score_info['details']['content_score'],
                        'html': score_info['details']['html_score'],
                        'script': score_info['details']['script_score'],
                        'specificity_bonus': score_info['details']['specificity_bonus']
                    }
                })

        # Sort by confidence (highest first)
        detected_frameworks.sort(key=lambda x: x['confidence'], reverse=True)

        # Limit to top 3 most confident detections to avoid noise
        return detected_frameworks[:3]

    def _resolve_framework_conflicts(self, framework_scores: Dict[str, Dict]) -> Dict[str, Dict]:
        """
        Resolve conflicts between similar frameworks and apply penalties.

        Args:
            framework_scores: Dictionary of framework scores

        Returns:
            Resolved framework scores
        """
        # Define framework conflict groups (mutually exclusive or unlikely to coexist)
        conflict_groups = [
            # Python frameworks
            ['Django', 'Flask', 'FastAPI', 'Tornado', 'Pyramid', 'Bottle'],
            # PHP frameworks
            ['Laravel', 'CodeIgniter', 'Symfony', 'CakePHP', 'Zend Framework', 'Yii', 'Phalcon'],
            # Node.js frameworks
            ['Express.js', 'Koa', 'Hapi', 'Fastify', 'NestJS'],
            # Java frameworks
            ['Spring Boot', 'Struts', 'JSF', 'Play Framework'],
            # Frontend frameworks
            ['React', 'Vue.js', 'Angular'],
            # .NET frameworks
            ['ASP.NET'],
            # Ruby frameworks
            ['Ruby on Rails']
        ]

        resolved_scores = framework_scores.copy()

        # For each conflict group, apply penalties if multiple frameworks detected
        for group in conflict_groups:
            detected_in_group = []
            for framework in group:
                if framework in resolved_scores:
                    detected_in_group.append(framework)

            if len(detected_in_group) > 1:
                # Sort by score to keep the highest scoring framework
                group_scores = [(fw, resolved_scores[fw]['score']) for fw in detected_in_group]
                group_scores.sort(key=lambda x: x[1], reverse=True)

                # Keep the top framework, apply penalties to others
                for i, (framework, score) in enumerate(group_scores):
                    if i == 0:
                        # Top framework gets a small bonus for being most confident
                        resolved_scores[framework]['score'] += 5
                        resolved_scores[framework]['details']['specificity_bonus'] += 5
                    else:
                        # Other frameworks get penalties
                        penalty = 20 + (i - 1) * 10  # Increasing penalty
                        resolved_scores[framework]['score'] -= penalty
                        resolved_scores[framework]['details']['conflict_penalty'] = penalty

                        # If score drops too low, remove it
                        if resolved_scores[framework]['score'] < 15:
                            del resolved_scores[framework]

        # Additional logic: penalize generic detections when specific ones exist
        self._penalize_generic_detections(resolved_scores)

        return resolved_scores

    def _penalize_generic_detections(self, framework_scores: Dict[str, Dict]) -> None:
        """
        Penalize generic framework detections when more specific ones exist.

        Args:
            framework_scores: Framework scores to modify in-place
        """
        # Define specificity levels (higher number = more specific)
        specificity_levels = {
            # Very specific frameworks
            'Django': 5,
            'Laravel': 5,
            'Spring Boot': 5,
            'Ruby on Rails': 5,
            'Express.js': 4,
            'Flask': 4,
            'CodeIgniter': 4,
            'Symfony': 4,
            'React': 4,
            'Vue.js': 4,
            'Angular': 4,

            # Moderately specific
            'ASP.NET': 3,
            'Koa': 3,
            'Hapi': 3,
            'NestJS': 3,
            'CakePHP': 3,
            'Yii': 3,

            # Generic/broad frameworks
            'FastAPI': 2,
            'Tornado': 2,
            'Fastify': 2,
            'Pyramid': 2,
            'Bottle': 2,
            'Struts': 2,
            'JSF': 2
        }

        # Find the highest specificity level among detected frameworks
        max_specificity = 0
        for framework in framework_scores:
            specificity = specificity_levels.get(framework, 1)
            max_specificity = max(max_specificity, specificity)

        # Apply penalties to less specific frameworks
        frameworks_to_remove = []
        for framework in framework_scores:
            specificity = specificity_levels.get(framework, 1)
            if specificity < max_specificity - 1:  # Allow 1 level difference
                penalty = (max_specificity - specificity) * 15
                framework_scores[framework]['score'] -= penalty
                framework_scores[framework]['details']['conflict_penalty'] += penalty

                if framework_scores[framework]['score'] < 20:
                    frameworks_to_remove.append(framework)

        # Remove frameworks with too low scores
        for framework in frameworks_to_remove:
            del framework_scores[framework]

    async def _detect_cms(self, target: str, response: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Enhanced Content Management System detection with improved confidence scoring.

        Args:
            target: Target URL
            response: Response data

        Returns:
            List of detected CMS with accurate confidence scores
        """
        detected_cms = []
        headers = response.get('headers', {})
        content = response.get('content', '')
        content_lower = content.lower()

        cms_scores = {}

        for cms, signatures in self.CMS_SIGNATURES.items():
            score_details = {
                'generator_score': 0,
                'path_score': 0,
                'content_score': 0,
                'html_score': 0,
                'script_score': 0,
                'header_score': 0,
                'cookie_score': 0,
                'file_score': 0,
                'version_score': 0,
                'evidence': [],
                'version': 'Unknown',
                'specificity_bonus': 0
            }

            # Meta generator (highest confidence for CMS)
            if 'meta' in signatures:
                for meta_type in signatures['meta']:
                    if meta_type == 'generator':
                        generator_pattern = r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']*)'
                        generator_matches = re.findall(generator_pattern, content, re.IGNORECASE)
                        for generator_content in generator_matches:
                            if cms.lower() in generator_content.lower():
                                score_details['generator_score'] += 60  # Very high confidence
                                score_details['evidence'].append(f"Generator meta: {generator_content}")

                                # Extract version from generator if possible
                                version_match = re.search(rf'{cms}[/\s]+(\d+\.\d+(?:\.\d+)?)', generator_content, re.IGNORECASE)
                                if version_match:
                                    score_details['version'] = version_match.group(1)
                                    score_details['version_score'] += 15

            # CMS-specific paths (high confidence)
            if 'paths' in signatures:
                unique_paths = 0
                for path in signatures['paths']:
                    if path.lower() in content_lower:
                        unique_paths += 1
                        score_details['evidence'].append(f"CMS path: {path}")

                if unique_paths > 0:
                    # Multiple unique paths increase confidence significantly
                    score_details['path_score'] = min(30 + (unique_paths - 1) * 15, 70)

            # HTML patterns (medium-high confidence)
            if 'html' in signatures:
                for pattern in signatures['html']:
                    matches = re.findall(pattern, content, re.IGNORECASE)
                    if matches:
                        match_count = len(matches)
                        pattern_score = min(25 + (match_count - 1) * 5, 40)
                        score_details['html_score'] += pattern_score
                        score_details['evidence'].append(f"HTML pattern: {pattern} ({match_count} matches)")

            # Content patterns (medium confidence)
            if 'content' in signatures:
                for pattern in signatures['content']:
                    matches = re.findall(pattern, content, re.IGNORECASE)
                    if matches:
                        match_count = len(matches)
                        pattern_score = min(20 + (match_count - 1) * 3, 35)
                        score_details['content_score'] += pattern_score
                        score_details['evidence'].append(f"Content pattern: {pattern} ({match_count} matches)")

            # Script sources (medium-high confidence)
            if 'scripts' in signatures:
                for script_pattern in signatures['scripts']:
                    matches = re.findall(script_pattern, content, re.IGNORECASE)
                    if matches:
                        match_count = len(matches)
                        script_score = min(25 + (match_count - 1) * 5, 40)
                        score_details['script_score'] += script_score
                        score_details['evidence'].append(f"Script pattern: {script_pattern} ({match_count} matches)")

            # Headers (high confidence)
            if 'headers' in signatures:
                for header in signatures['headers']:
                    if header in headers:
                        header_value = headers[header]
                        if cms.lower() in header_value.lower():
                            score_details['header_score'] += 50  # Very specific
                        else:
                            score_details['header_score'] += 30
                        score_details['evidence'].append(f"Header: {header}={header_value}")

            # Cookies (high confidence)
            if 'cookies' in signatures:
                set_cookie = headers.get('Set-Cookie', '')
                for cookie in signatures['cookies']:
                    if cookie.lower() in set_cookie.lower():
                        score_details['cookie_score'] += 35
                        score_details['evidence'].append(f"CMS cookie: {cookie}")

            # Specific files (medium confidence)
            if 'files' in signatures:
                for file_name in signatures['files']:
                    if file_name.lower() in content_lower:
                        score_details['file_score'] += 15
                        score_details['evidence'].append(f"CMS file: {file_name}")

            # Error patterns (very high confidence)
            if 'errors' in signatures:
                for error in signatures['errors']:
                    if error.lower() in content_lower:
                        score_details['error_score'] += 60  # Very high confidence for errors
                        score_details['evidence'].append(f"CMS error pattern: {error}")

            # API endpoints check (high confidence)
            if 'api_endpoints' in signatures:
                for endpoint in signatures['api_endpoints']:
                    if endpoint.lower() in content_lower:
                        score_details['api_score'] = score_details.get('api_score', 0) + 40
                        score_details['evidence'].append(f"API endpoint: {endpoint}")

            # Version detection (bonus)
            if 'version_regex' in signatures and score_details['version'] == 'Unknown':
                version_match = re.search(signatures['version_regex'], content, re.IGNORECASE)
                if version_match:
                    score_details['version'] = version_match.group(1)
                    score_details['version_score'] += 15
                    score_details['evidence'].append(f"Version detected: {score_details['version']}")

            # Calculate total score
            total_score = (
                score_details['generator_score'] +
                score_details['path_score'] +
                score_details['content_score'] +
                score_details['html_score'] +
                score_details['script_score'] +
                score_details['header_score'] +
                score_details['cookie_score'] +
                score_details['file_score'] +
                score_details['version_score'] +
                score_details.get('error_score', 0) +
                score_details.get('api_score', 0)
            )

            # Apply specificity bonus for multiple high-confidence indicators
            high_confidence_indicators = 0
            if score_details['generator_score'] >= 50:
                high_confidence_indicators += 2  # Generator is very important
            if score_details['path_score'] >= 30:
                high_confidence_indicators += 1
            if score_details['header_score'] >= 30:
                high_confidence_indicators += 1
            if score_details['cookie_score'] >= 30:
                high_confidence_indicators += 1
            if score_details.get('error_score', 0) >= 50:
                high_confidence_indicators += 2  # Errors are very specific
            if score_details.get('api_score', 0) >= 30:
                high_confidence_indicators += 1

            if high_confidence_indicators >= 2:
                score_details['specificity_bonus'] = 10 * high_confidence_indicators
                total_score += score_details['specificity_bonus']

            if total_score > 0:
                cms_scores[cms] = {
                    'score': total_score,
                    'details': score_details
                }

        # Resolve CMS conflicts (only one CMS should be detected typically)
        cms_scores = self._resolve_cms_conflicts(cms_scores)

        # Convert to final results
        for cms, score_info in cms_scores.items():
            final_score = min(score_info['score'], 100)
            if final_score >= 35:  # Higher threshold for CMS
                detected_cms.append({
                    'name': cms,
                    'version': score_info['details']['version'],
                    'confidence': final_score,
                    'evidence': score_info['details']['evidence'],
                    'category': 'Content Management System',
                    'score_breakdown': {
                        'generator': score_info['details']['generator_score'],
                        'paths': score_info['details']['path_score'],
                        'content': score_info['details']['content_score'],
                        'scripts': score_info['details']['script_score'],
                        'errors': score_info['details'].get('error_score', 0),
                        'api': score_info['details'].get('api_score', 0),
                        'specificity_bonus': score_info['details']['specificity_bonus']
                    }
                })

        # Enhanced version detection for top CMS
        for cms_info in detected_cms:
            if cms_info['version'] == 'Unknown':
                enhanced_version = await self._enhanced_version_detection(target, cms_info['name'])
                if enhanced_version:
                    cms_info['version'] = enhanced_version
                    cms_info['confidence'] += 5  # Bonus for version detection

        # Sort by confidence and limit to top 2
        detected_cms.sort(key=lambda x: x['confidence'], reverse=True)
        return detected_cms[:2]

    def _resolve_cms_conflicts(self, cms_scores: Dict[str, Dict]) -> Dict[str, Dict]:
        """
        Resolve conflicts between CMS detections.

        Args:
            cms_scores: Dictionary of CMS scores

        Returns:
            Resolved CMS scores
        """
        if len(cms_scores) <= 1:
            return cms_scores

        # Sort by score
        sorted_cms = sorted(cms_scores.items(), key=lambda x: x[1]['score'], reverse=True)

        # If the top CMS has a significantly higher score, remove others
        if len(sorted_cms) >= 2:
            top_score = sorted_cms[0][1]['score']
            second_score = sorted_cms[1][1]['score']

            if top_score > second_score * 1.5:  # 50% higher
                # Keep only the top CMS
                return {sorted_cms[0][0]: sorted_cms[0][1]}

        # Otherwise, apply penalties to lower-scoring CMS
        resolved_scores = {}
        for i, (cms, score_info) in enumerate(sorted_cms):
            if i == 0:
                resolved_scores[cms] = score_info
            else:
                # Apply penalty to subsequent CMS
                penalty = 20 + i * 10
                score_info['score'] -= penalty
                if score_info['score'] >= 25:
                    resolved_scores[cms] = score_info

        return resolved_scores

    async def _enhanced_version_detection(self, target: str, cms_name: str) -> Optional[str]:
        """
        Enhanced version detection for specific CMS using multiple methods.

        Args:
            target: Target URL
            cms_name: Name of the detected CMS

        Returns:
            Detected version or None
        """
        version = None

        # CMS-specific version detection strategies
        if cms_name == 'WordPress':
            version = await self._detect_wordpress_version(target)
        elif cms_name == 'Joomla':
            version = await self._detect_joomla_version(target)
        elif cms_name == 'Drupal':
            version = await self._detect_drupal_version(target)
        elif cms_name == 'phpBB':
            version = await self._detect_phpbb_version(target)
        elif cms_name == 'MediaWiki':
            version = await self._detect_mediawiki_version(target)

        return version

    async def _detect_wordpress_version(self, target: str) -> Optional[str]:
        """
        Detect WordPress version using multiple methods.

        Args:
            target: Target URL

        Returns:
            WordPress version or None
        """
        # Method 1: Check wp-includes/version.php
        version_urls = [
            '/wp-includes/version.php',
            '/wp-admin/includes/update-core.php',
            '/readme.html'
        ]

        for url_path in version_urls:
            try:
                test_url = urljoin(target, url_path)
                response = await self._make_request(test_url)
                if response and response.get('status_code') == 200:
                    content = response.get('content', '')

                    # Look for version patterns
                    version_patterns = [
                        r'\$wp_version\s*=\s*[\'"]([0-9.]+)[\'"]',
                        r'Version\s+([0-9.]+)',
                        r'WordPress\s+([0-9.]+)',
                        r'wp_version\s*=\s*[\'"]([0-9.]+)[\'"]'
                    ]

                    for pattern in version_patterns:
                        match = re.search(pattern, content, re.IGNORECASE)
                        if match:
                            return match.group(1)
            except Exception as e:
                self.logger.debug(f"Error checking WordPress version at {url_path}: {e}")
                continue

        # Method 2: Check WordPress API
        try:
            api_url = urljoin(target, '/wp-json/wp/v2/')
            response = await self._make_request(api_url)
            if response and response.get('status_code') == 200:
                # API is available, try to get version from headers or response
                headers = response.get('headers', {})
                if 'X-WP-Version' in headers:
                    return headers['X-WP-Version']
        except Exception as e:
            self.logger.debug(f"Error checking WordPress API: {e}")

        return None

    async def _detect_joomla_version(self, target: str) -> Optional[str]:
        """
        Detect Joomla version.

        Args:
            target: Target URL

        Returns:
            Joomla version or None
        """
        # Check common Joomla version files
        version_urls = [
            '/administrator/manifests/files/joomla.xml',
            '/language/en-GB/en-GB.xml',
            '/administrator/components/com_admin/admin.xml'
        ]

        for url_path in version_urls:
            try:
                test_url = urljoin(target, url_path)
                response = await self._make_request(test_url)
                if response and response.get('status_code') == 200:
                    content = response.get('content', '')

                    # Look for version in XML
                    version_patterns = [
                        r'<version>([0-9.]+)</version>',
                        r'version="([0-9.]+)"',
                        r'Joomla!\s+([0-9.]+)'
                    ]

                    for pattern in version_patterns:
                        match = re.search(pattern, content, re.IGNORECASE)
                        if match:
                            return match.group(1)
            except Exception as e:
                self.logger.debug(f"Error checking Joomla version at {url_path}: {e}")
                continue

        return None

    async def _detect_drupal_version(self, target: str) -> Optional[str]:
        """
        Detect Drupal version.

        Args:
            target: Target URL

        Returns:
            Drupal version or None
        """
        # Check Drupal version files
        version_urls = [
            '/CHANGELOG.txt',
            '/core/CHANGELOG.txt',
            '/modules/system/system.info'
        ]

        for url_path in version_urls:
            try:
                test_url = urljoin(target, url_path)
                response = await self._make_request(test_url)
                if response and response.get('status_code') == 200:
                    content = response.get('content', '')

                    # Look for version patterns
                    version_patterns = [
                        r'Drupal\s+([0-9.]+)',
                        r'version\s*=\s*"?([0-9.]+)"?',
                        r'VERSION\s*=\s*"?([0-9.]+)"?'
                    ]

                    for pattern in version_patterns:
                        match = re.search(pattern, content, re.IGNORECASE)
                        if match:
                            return match.group(1)
            except Exception as e:
                self.logger.debug(f"Error checking Drupal version at {url_path}: {e}")
                continue

        return None

    async def _detect_phpbb_version(self, target: str) -> Optional[str]:
        """
        Detect phpBB version.

        Args:
            target: Target URL

        Returns:
            phpBB version or None
        """
        # Check phpBB version indicators
        try:
            # Check main page for version info
            response = await self._make_request(target)
            if response and response.get('status_code') == 200:
                content = response.get('content', '')

                # Look for version in meta tags or comments
                version_patterns = [
                    r'phpBB\s+([0-9.]+)',
                    r'Powered by phpBB.*?([0-9.]+)',
                    r'phpbb_version[\'"]?\s*:\s*[\'"]([0-9.]+)[\'"]'
                ]

                for pattern in version_patterns:
                    match = re.search(pattern, content, re.IGNORECASE)
                    if match:
                        return match.group(1)
        except Exception as e:
            self.logger.debug(f"Error checking phpBB version: {e}")

        return None

    async def _detect_mediawiki_version(self, target: str) -> Optional[str]:
        """
        Detect MediaWiki version.

        Args:
            target: Target URL

        Returns:
            MediaWiki version or None
        """
        # Check MediaWiki API for version
        try:
            api_url = urljoin(target, '/api.php?action=query&meta=siteinfo&format=json')
            response = await self._make_request(api_url)
            if response and response.get('status_code') == 200:
                content = response.get('content', '')

                # Parse JSON response
                try:
                    import json
                    data = json.loads(content)
                    if 'query' in data and 'general' in data['query']:
                        generator = data['query']['general'].get('generator', '')
                        version_match = re.search(r'MediaWiki\s+([0-9.]+)', generator)
                        if version_match:
                            return version_match.group(1)
                except json.JSONDecodeError:
                    pass

                # Fallback to regex search
                version_patterns = [
                    r'MediaWiki\s+([0-9.]+)',
                    r'"generator":"MediaWiki\s+([0-9.]+)"'
                ]

                for pattern in version_patterns:
                    match = re.search(pattern, content, re.IGNORECASE)
                    if match:
                        return match.group(1)
        except Exception as e:
            self.logger.debug(f"Error checking MediaWiki version: {e}")

        return None

    def _detect_servers(self, response: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Detect server software.

        Args:
            response: Response data

        Returns:
            List of detected servers
        """
        detected_servers = []
        headers = response.get('headers', {})
        server_header = headers.get('Server', '')

        for server, patterns in self.SERVER_PATTERNS.items():
            for pattern in patterns:
                match = re.search(pattern, server_header, re.IGNORECASE)
                if match:
                    version = match.group(1) if match.groups() else 'Unknown'
                    detected_servers.append({
                        'name': server,
                        'version': version,
                        'evidence': f"Server header: {server_header}",
                        'category': 'Web Server'
                    })
                    break

        # Check for additional server indicators in other headers
        if 'CF-RAY' in headers:
            detected_servers.append({
                'name': 'Cloudflare',
                'version': 'Unknown',
                'evidence': 'CF-RAY header present',
                'category': 'CDN/Proxy'
            })

        return detected_servers

    def _detect_technology_stack(self, response: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Detect technology stack.

        Args:
            response: Response data

        Returns:
            List of detected technologies
        """
        detected_technologies = []
        headers = response.get('headers', {})
        content = response.get('content', '').lower()

        for tech, indicators in self.TECH_STACK_INDICATORS.items():
            confidence = 0
            evidence = []

            # Check headers
            if 'headers' in indicators:
                for header in indicators['headers']:
                    header_value = headers.get(header, '')
                    if tech.lower() in header_value.lower():
                        confidence += 30
                        evidence.append(f"Header {header}: {header_value}")

            # Check cookies
            if 'cookies' in indicators:
                set_cookie = headers.get('Set-Cookie', '')
                for cookie in indicators['cookies']:
                    if cookie.lower() in set_cookie.lower():
                        confidence += 25
                        evidence.append(f"Cookie: {cookie}")

            # Check content
            if 'content' in indicators:
                for pattern in indicators['content']:
                    if pattern.lower() in content:
                        confidence += 15
                        evidence.append(f"Content: {pattern}")

            # Check file extensions in content
            if 'extensions' in indicators:
                for ext in indicators['extensions']:
                    if ext in content:
                        confidence += 10
                        evidence.append(f"Extension: {ext}")

            if confidence > 15:
                detected_technologies.append({
                    'name': tech,
                    'confidence': min(confidence, 100),
                    'evidence': evidence,
                    'category': 'Technology Stack'
                })

        return detected_technologies

    async def _check_common_paths(self, target: str) -> Dict[str, Any]:
        """
        Check for common paths that might reveal information.

        Args:
            target: Target URL

        Returns:
            Path analysis results
        """
        common_paths = [
            '/robots.txt', '/sitemap.xml', '/.well-known/security.txt',
            '/admin', '/administrator', '/wp-admin', '/phpmyadmin',
            '/.git/', '/.svn/', '/.env', '/config.php'
        ]

        path_results = {
            'accessible_paths': [],
            'interesting_files': [],
            'admin_panels': []
        }

        # Check a few critical paths (limit to avoid too many requests)
        critical_paths = ['/robots.txt', '/admin', '/wp-admin', '/.env']

        for path in critical_paths:
            try:
                url = urljoin(target, path)
                response = await self._fetch_page(url)

                if response and response.get('status_code') == 200:
                    if path in ['/admin', '/wp-admin', '/administrator']:
                        path_results['admin_panels'].append(path)
                    elif path in ['/robots.txt', '/.env', '/config.php']:
                        path_results['interesting_files'].append(path)
                    else:
                        path_results['accessible_paths'].append(path)

            except Exception as e:
                self.logger.debug(f"Failed to check path {path}: {e}")

        return path_results

    async def _detect_javascript_libraries(self, response: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Detect JavaScript libraries and frameworks.

        Args:
            response: Response data

        Returns:
            List of detected JavaScript libraries
        """
        js_libraries = []
        content = response.get('content', '')

        # Common JavaScript library patterns
        js_patterns = {
            'jQuery': [r'jquery[.-](\d+\.\d+\.\d+)', r'jquery\.min\.js'],
            'React': [r'react[.-](\d+\.\d+\.\d+)', r'react\.min\.js'],
            'Vue.js': [r'vue[.-](\d+\.\d+\.\d+)', r'vue\.min\.js'],
            'Angular': [r'angular[.-](\d+\.\d+\.\d+)', r'angular\.min\.js'],
            'Bootstrap': [r'bootstrap[.-](\d+\.\d+\.\d+)', r'bootstrap\.min\.css'],
            'Font Awesome': [r'font-awesome', r'fontawesome'],
            'Moment.js': [r'moment[.-](\d+\.\d+\.\d+)', r'moment\.min\.js'],
            'Lodash': [r'lodash[.-](\d+\.\d+\.\d+)', r'lodash\.min\.js']
        }

        for library, patterns in js_patterns.items():
            for pattern in patterns:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    version = match.group(1) if match.groups() else 'Unknown'
                    js_libraries.append({
                        'name': library,
                        'version': version,
                        'evidence': match.group(0),
                        'category': 'JavaScript Library'
                    })
                    break  # Only add once per library

        return js_libraries

    def _analyze_security_features(self, response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze security features and headers.

        Args:
            response: Response data

        Returns:
            Security analysis results
        """
        headers = response.get('headers', {})
        content = response.get('content', '')

        security_analysis = {
            'security_headers': {},
            'security_score': 0,
            'recommendations': [],
            'vulnerabilities': []
        }

        # Check security headers
        security_headers = {
            'X-Frame-Options': 'Clickjacking protection',
            'X-XSS-Protection': 'XSS protection',
            'X-Content-Type-Options': 'MIME type sniffing protection',
            'Strict-Transport-Security': 'HTTPS enforcement',
            'Content-Security-Policy': 'Content injection protection',
            'Referrer-Policy': 'Referrer information control'
        }

        for header, description in security_headers.items():
            if header in headers:
                security_analysis['security_headers'][header] = {
                    'value': headers[header],
                    'description': description,
                    'present': True
                }
                security_analysis['security_score'] += 15
            else:
                security_analysis['security_headers'][header] = {
                    'value': None,
                    'description': description,
                    'present': False
                }
                security_analysis['recommendations'].append(f"Add {header} header for {description}")

        # Check for potential vulnerabilities
        if 'X-Powered-By' in headers:
            security_analysis['vulnerabilities'].append("X-Powered-By header reveals technology stack")

        if 'Server' in headers and headers['Server'] != 'Unknown':
            server_header = headers['Server']
            if any(version in server_header for version in ['1.', '2.', '3.', '4.', '5.']):
                security_analysis['vulnerabilities'].append("Server header reveals version information")

        # Check for HTTPS
        if response.get('url', '').startswith('https://'):
            security_analysis['security_score'] += 10
        else:
            security_analysis['recommendations'].append("Implement HTTPS for secure communication")

        return security_analysis

    def _generate_analysis(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate comprehensive analysis from fingerprinting results.

        Args:
            results: Fingerprinting results

        Returns:
            Analysis summary
        """
        analysis = {
            'summary': {},
            'technology_stack': [],
            'security_assessment': {},
            'recommendations': []
        }

        # Generate summary
        total_detections = (
            len(results.get('frameworks', [])) +
            len(results.get('cms', [])) +
            len(results.get('servers', [])) +
            len(results.get('technologies', [])) +
            len(results.get('javascript_libraries', []))
        )

        analysis['summary'] = {
            'total_detections': total_detections,
            'frameworks_detected': len(results.get('frameworks', [])),
            'cms_detected': len(results.get('cms', [])),
            'servers_detected': len(results.get('servers', [])),
            'technologies_detected': len(results.get('technologies', [])),
            'js_libraries_detected': len(results.get('javascript_libraries', []))
        }

        # Compile technology stack
        for category in ['frameworks', 'cms', 'servers', 'technologies']:
            for item in results.get(category, []):
                analysis['technology_stack'].append({
                    'name': item.get('name'),
                    'category': item.get('category', category),
                    'confidence': item.get('confidence', 100)
                })

        # Security assessment
        security_features = results.get('security_features', {})
        analysis['security_assessment'] = {
            'security_score': security_features.get('security_score', 0),
            'security_headers_count': len(security_features.get('security_headers', {})),
            'vulnerabilities_found': len(security_features.get('vulnerabilities', [])),
            'recommendations_count': len(security_features.get('recommendations', []))
        }

        # Generate recommendations
        if analysis['security_assessment']['security_score'] < 50:
            analysis['recommendations'].append("Improve security headers implementation")

        if results.get('cms'):
            analysis['recommendations'].append("Ensure CMS is updated to latest version")

        if any('Unknown' in item.get('version', '') for item in results.get('servers', [])):
            analysis['recommendations'].append("Consider hiding server version information")

        return analysis

    def _detect_forms(self, response: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Detect HTML forms and input fields for vulnerability testing.

        Args:
            response: Response data

        Returns:
            List of detected forms with their input fields
        """
        forms_detected = []
        content = response.get('content', '')

        if not content:
            return forms_detected

        # Find all forms using regex
        form_pattern = r'<form[^>]*>(.*?)</form>'
        forms = re.finditer(form_pattern, content, re.IGNORECASE | re.DOTALL)

        for form_match in forms:
            form_html = form_match.group(0)
            form_content = form_match.group(1)

            # Extract form attributes
            form_info = {
                'form_html': form_html[:500],  # Limit size
                'action': self._extract_form_attribute(form_html, 'action'),
                'method': self._extract_form_attribute(form_html, 'method') or 'GET',
                'inputs': [],
                'has_file_upload': False,
                'has_search_field': False,
                'has_login_field': False,
                'csrf_protection': False
            }

            # Find all input fields
            input_pattern = r'<input[^>]*>'
            inputs = re.finditer(input_pattern, form_content, re.IGNORECASE)

            for input_match in inputs:
                input_html = input_match.group(0)
                input_info = {
                    'type': self._extract_form_attribute(input_html, 'type') or 'text',
                    'name': self._extract_form_attribute(input_html, 'name'),
                    'id': self._extract_form_attribute(input_html, 'id'),
                    'value': self._extract_form_attribute(input_html, 'value'),
                    'placeholder': self._extract_form_attribute(input_html, 'placeholder'),
                    'html': input_html
                }

                # Classify input types
                input_type = input_info['type'].lower()
                input_name = (input_info['name'] or '').lower()
                input_id = (input_info['id'] or '').lower()
                placeholder = (input_info['placeholder'] or '').lower()

                # Check for specific field types
                if input_type == 'file':
                    form_info['has_file_upload'] = True

                if input_type == 'password' or 'password' in input_name:
                    form_info['has_login_field'] = True

                if ('search' in input_name or 'search' in input_id or
                    'search' in placeholder or input_type == 'search'):
                    form_info['has_search_field'] = True

                if ('csrf' in input_name or 'token' in input_name or
                    '_token' in input_name):
                    form_info['csrf_protection'] = True

                form_info['inputs'].append(input_info)

            # Find textarea fields
            textarea_pattern = r'<textarea[^>]*>.*?</textarea>'
            textareas = re.finditer(textarea_pattern, form_content, re.IGNORECASE | re.DOTALL)

            for textarea_match in textareas:
                textarea_html = textarea_match.group(0)
                textarea_info = {
                    'type': 'textarea',
                    'name': self._extract_form_attribute(textarea_html, 'name'),
                    'id': self._extract_form_attribute(textarea_html, 'id'),
                    'placeholder': self._extract_form_attribute(textarea_html, 'placeholder'),
                    'html': textarea_html[:200]  # Limit size
                }

                form_info['inputs'].append(textarea_info)

            # Find select fields
            select_pattern = r'<select[^>]*>.*?</select>'
            selects = re.finditer(select_pattern, form_content, re.IGNORECASE | re.DOTALL)

            for select_match in selects:
                select_html = select_match.group(0)
                select_info = {
                    'type': 'select',
                    'name': self._extract_form_attribute(select_html, 'name'),
                    'id': self._extract_form_attribute(select_html, 'id'),
                    'html': select_html[:200]  # Limit size
                }

                form_info['inputs'].append(select_info)

            # Only add forms that have input fields
            if form_info['inputs']:
                forms_detected.append(form_info)

        return forms_detected

    def _extract_form_attribute(self, html: str, attribute: str) -> Optional[str]:
        """
        Extract attribute value from HTML element.

        Args:
            html: HTML string
            attribute: Attribute name to extract

        Returns:
            Attribute value or None
        """
        # Try different quote styles
        patterns = [
            rf'{attribute}=["\']([^"\']*)["\']',
            rf'{attribute}=([^\s>]+)'
        ]

        for pattern in patterns:
            match = re.search(pattern, html, re.IGNORECASE)
            if match:
                return match.group(1)

        return None