// Data parsed from the leak file
        const breaches = [{"url":"https:\/\/accounts.google.com\/v3\/signin\/challenge\/pwd","username":"allenelmarie@gmail.com","password":"Elizmarie2010"},{"url":"http:\/\/10.0.0.2\/page\/quicksetup\/quicksetup.shtml","username":"admin","password":"Nathan2004#"},{"url":"https:\/\/online.emetgroup.co.za\/login\/index.php","username":"em1986","password":"Nathan2004#"},{"url":"https:\/\/auth.cricut.com\/login","username":"allenelmarie@gmail.com","password":"Nathan2004#"},{"url":"https:\/\/www.netflix.com\/za\/login","username":"jacoallen34@gmail.com","password":"elizmarie"},{"url":"https:\/\/id.discovery.co.za\/Account\/Login","username":"elmarieallen","password":"yangco2002"},{"url":"https:\/\/app.clearscore.com\/login","username":"allenelmarie@gmail.com","password":"Zelmarie"},{"url":"https:\/\/ib.absa.co.za\/absa-online\/registration\/","username":"4081934163","password":"i"},{"url":"https:\/\/paynow.tvlic.co.za\/login.jsp","username":"0766472265","password":"Yangco2002#"},{"url":"android:\/\/zQxb6hXv1MJiC1Yyotdhi8HP-y7fwPcOLwPOWTwWKpP2VXcbsuIiI4iJ1KV0Dz3LzVsUuKJmYCBIUAxnsPB9FA==@com.facebook.katana\/","username":"allenelmarie@gmail.com","password":"elizmarie"},{"url":"https:\/\/ib.absa.co.za\/absa-online\/registration\/","username":"4483860007559359","password":"1202"},{"url":"https:\/\/secure.homechoice.co.za\/auth\/realms\/occ\/login-actions\/authenticate","username":"jacoallen34@gmail.com","password":"Zelmarie"},{"url":"https:\/\/www.finchoice.mobi\/Account\/Login","username":"0824470036","password":"Nathan"},{"url":"https:\/\/www.mycreditcheck.co.za\/","username":"8207060046086","password":"Nathan2004#"},{"url":"android:\/\/O9-10LdG5O65lUpS3m4JynAkBrk3kZe8dXWqDtETCR2nT2MXBJdUp0MJYzAqCdKOggxy6Mq1e6Of_pC43bB-yA==@tv.sabcplus.vod\/","username":"0766472265","password":"Nathan2004#"},{"url":"https:\/\/secure.sarsefiling.co.za\/app\/auth\/password","username":"allenelmarie@gmail.com","password":"Nathan2004#"},{"url":"android:\/\/Jzj5T2E45Hb33D-lk-EHZVCrb7a064dEicTwrTYQYGXO99JqE2YERhbMP1qLogwJiy87OsBzC09Gk094Z-U_hg==@com.netflix.mediaclient\/","username":"jacoallen34@gmail.com","password":"Nathan2004"},{"url":"https:\/\/login.live.com\/","username":"allenelmarie@gmail.com","password":"Zelmarie"},{"url":"https:\/\/ufiling.labour.gov.za\/uif\/registration-successful","username":"Elmarieallen","password":"Nathan2004#"}];

        // Mock sources including the Telegram channel from the leak
        const mockSources = [
            { url: 'https://t.me/+rMuWY29Y-nI0YTY0', type: 'Telegram', status: 'Active' },
            { url: 'http://example.onion', type: 'Onion', status: 'Active' },
            { url: 'https://pastebin.com', type: 'Surface', status: 'Active' },
            { url: 'http://dead.onion', type: 'Onion', status: 'Dead' }
        ];

        // Mock chart data
        const mockChartData = {
            labels: ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep'],
            datasets: [{
                label: 'Number of Leaks per Month',
                data: [5, 10, 8, 15, 12, 20, 18, 22, 25],
                backgroundColor: 'rgba(75, 192, 192, 0.2)',
                borderColor: 'rgba(75, 192, 192, 1)',
                borderWidth: 1
            }]
        };

        // Mock pastes (empty for this demo, as no paste data in the file)
        const mockPastes = [];

        document.getElementById('searchForm').addEventListener('submit', function(event) {
            event.preventDefault();
            const searchType = document.getElementById('searchType').value;
            const query = document.getElementById('searchInput').value.toLowerCase();
            const resultMessage = document.getElementById('resultMessage');
            const breachList = document.getElementById('breachList');
            const pasteList = document.getElementById('pasteList');
            const sourcesList = document.getElementById('sourcesList');
            const resultSection = document.getElementById('resultSection');
            const breachTimeline = document.getElementById('breachTimeline');

            // Clear previous results
            breachList.innerHTML = '';
            pasteList.innerHTML = '';
            sourcesList.innerHTML = '';
            breachTimeline.innerHTML = '';

            // Filter breaches based on search type
            let filteredBreaches = [];
            if (searchType === 'email') {
                filteredBreaches = breaches.filter(b => b.username.toLowerCase() === query && b.username.includes('@'));
            } else if (searchType === 'username') {
                filteredBreaches = breaches.filter(b => b.username.toLowerCase().includes(query));
            } else if (searchType === 'domain') {
                filteredBreaches = breaches.filter(b => {
                    const urlDomain = b.url.toLowerCase().replace(/^(https?:\/\/|android:\/\/.*@)/, '').split('/')[0];
                    const userDomain = b.username.includes('@') ? b.username.split('@')[1].toLowerCase() : '';
                    return urlDomain.includes(query) || userDomain === query;
                });
            }

            if (filteredBreaches.length > 0) {
                resultMessage.innerHTML = '<div class="bad-news">Oh no — pwned!</div><p>This ' + searchType + ' has been found in multiple data breaches. Review the details below to see where your data was exposed.</p>';

                filteredBreaches.forEach(breach => {
                    const item = document.createElement('div');
                    item.classList.add('breach-item');
                    const title = breach.url.replace(/^(https?:\/\/|android:\/\/.*@)/, '').split('/')[0] || 'Unknown Site';
                    const description = `Exposed on 2025-09-10. Leak type: Credential Leak (classified via AI: Data Dump). Source: ${breach.url}. Compromised data: Username - ${breach.username}, Password - ${breach.password}.`;
                    item.innerHTML = `
                        <div class="breach-title">${title} Breach</div>
                        <div class="breach-description">${description}</div>
                    `;
                    breachList.appendChild(item);
                });

                // Timeline placeholder (using assumed date)
                breachTimeline.innerHTML = '<p>Timeline: All breaches detected around September 2025.</p>';
            } else {
                resultMessage.innerHTML = '<div class="good-news">Good news — no pwnage found!</div><p>This ' + searchType + ' wasn\'t found in any of the data breaches monitored by our system.</p>';
            }

            // Display mock pastes if any
            mockPastes.forEach(paste => {
                const row = document.createElement('tr');
                row.classList.add('paste-item');
                row.innerHTML = `
                    <td>${paste.title}</td>
                    <td>${paste.date}</td>
                    <td>${paste.emails}</td>
                `;
                pasteList.appendChild(row);
            });

            // Always show sources for demo
            mockSources.forEach(source => {
                const row = document.createElement('tr');
                row.innerHTML = `
                    <td>${source.url}</td>
                    <td>${source.type}</td>
                    <td>${source.status}</td>
                `;
                sourcesList.appendChild(row);
            });

            // Render chart
            const ctx = document.getElementById('leaksChart').getContext('2d');
            new Chart(ctx, {
                type: 'bar',
                data: mockChartData,
                options: {
                    scales: {
                        y: {
                            beginAtZero: true
                        }
                    }
                }
            });

            resultSection.style.display = 'block';
        });


