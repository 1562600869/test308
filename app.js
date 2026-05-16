const API_BASE = '';

document.addEventListener('DOMContentLoaded', function() {
    initTabs();
    loadAssets();
    loadAuthorizations();
    loadLogs();
    setupForms();
});

function initTabs() {
    const tabBtns = document.querySelectorAll('.tab-btn');
    tabBtns.forEach(btn => {
        btn.addEventListener('click', function() {
            const tabId = this.dataset.tab;
            
            tabBtns.forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
            
            this.classList.add('active');
            document.getElementById(tabId).classList.add('active');
        });
    });
}

function showToast(message, type = 'success') {
    const toast = document.getElementById('toast');
    toast.textContent = message;
    toast.className = `toast ${type}`;
    setTimeout(() => toast.classList.add('hidden'), 3000);
}

async function apiRequest(url, method = 'GET', data = null) {
    const options = {
        method,
        headers: {
            'Content-Type': 'application/json'
        }
    };
    if (data) options.body = JSON.stringify(data);
    
    try {
        const res = await fetch(API_BASE + url, options);
        return await res.json();
    } catch (e) {
        showToast('请求失败: ' + e.message, 'error');
        return null;
    }
}

function setupForms() {
    document.getElementById('assetForm').addEventListener('submit', async function(e) {
        e.preventDefault();
        const asset = {
            name: document.getElementById('assetName').value,
            url: document.getElementById('assetUrl').value,
            type: document.getElementById('assetType').value,
            access_level: document.getElementById('accessLevel').value,
            description: document.getElementById('assetDesc').value
        };
        const result = await apiRequest('/api/assets', 'POST', asset);
        if (result) {
            showToast('资产添加成功！');
            this.reset();
            loadAssets();
        }
    });

    document.getElementById('authForm').addEventListener('submit', async function(e) {
        e.preventDefault();
        const auth = {
            user_id: document.getElementById('userId').value,
            asset_id: document.getElementById('authAssetId').value,
            valid_days: document.getElementById('validDays').value ? parseInt(document.getElementById('validDays').value) : undefined,
            max_visits: document.getElementById('maxVisits').value ? parseInt(document.getElementById('maxVisits').value) : undefined,
            device_bound: document.getElementById('deviceBound').checked
        };
        const result = await apiRequest('/api/authorize', 'POST', auth);
        if (result) {
            showToast('授权颁发成功！');
            this.reset();
            loadAuthorizations();
        }
    });

    document.getElementById('tokenForm').addEventListener('submit', async function(e) {
        e.preventDefault();
        const data = { auth_id: document.getElementById('tokenAuthId').value };
        const result = await apiRequest('/api/token', 'POST', data);
        if (result && result.token) {
            const tokenResult = document.getElementById('tokenResult');
            tokenResult.classList.remove('hidden');
            tokenResult.innerHTML = `
                <h4>✅ 令牌生成成功！</h4>
                <p style="margin-bottom: 10px; font-size: 13px; color: #155724;">
                    有效期至: ${result.expires_at}
                </p>
                <div class="token-text">${result.token}</div>
                <button class="copy-btn" onclick="copyText('${result.token}')">复制令牌</button>
            `;
            showToast('令牌生成成功！');
        }
    });

    document.getElementById('revokeForm').addEventListener('submit', async function(e) {
        e.preventDefault();
        const token = document.getElementById('revokeToken').value;
        const result = await apiRequest('/api/revoke', 'POST', { token });
        if (result) {
            document.getElementById('revokeResult').innerHTML = `
                <div class="access-success">✅ ${result.message}</div>
            `;
            showToast('令牌已吊销！');
        }
    });

    document.getElementById('accessForm').addEventListener('submit', async function(e) {
        e.preventDefault();
        const token = document.getElementById('accessToken').value;
        
        try {
            const res = await fetch(API_BASE + '/api/access/test', {
                method: 'GET',
                headers: { 'Authorization': 'Bearer ' + token }
            });
            const result = await res.json();
            
            if (result.success) {
                document.getElementById('accessResult').innerHTML = `
                    <div class="access-success">
                        <h4>✅ 访问成功！</h4>
                        <p><strong>资产:</strong> ${result.asset.name}</p>
                        <p><strong>类型:</strong> ${result.asset.type}</p>
                        <p><strong>URL:</strong> <a href="${result.asset.url}" target="_blank">${result.asset.url}</a></p>
                        <p><strong>剩余访问次数:</strong> ${result.remaining_visits !== null ? result.remaining_visits : '不限'}</p>
                    </div>
                `;
                showToast('访问验证成功！');
                loadLogs();
            } else {
                document.getElementById('accessResult').innerHTML = `
                    <div class="access-error">
                        <h4>❌ 访问失败</h4>
                        <p>${result.error}</p>
                    </div>
                `;
            }
        } catch (e) {
            showToast('请求失败: ' + e.message, 'error');
        }
    });
}

async function loadAssets() {
    const result = await apiRequest('/api/assets');
    if (result) {
        const assets = result.assets || [];
        const assetsList = document.getElementById('assetsList');
        const authAssetSelect = document.getElementById('authAssetId');
        
        authAssetSelect.innerHTML = '<option value="">选择资产</option>';
        
        if (assets.length === 0) {
            assetsList.innerHTML = '<div class="empty-state">暂无资产，请先添加数字资产</div>';
            return;
        }
        
        assetsList.innerHTML = assets.map(asset => {
            authAssetSelect.innerHTML += `<option value="${asset.id}">${asset.name} (${asset.id})</option>`;
            
            const typeLabels = { document: '文档', audio: '音频', video: '视频', image: '图片', other: '其他' };
            const badgeClass = 'badge-' + asset.access_level;
            
            return `
                <div class="data-item">
                    <div class="data-item-header">
                        <span class="data-item-title">${asset.name}</span>
                        <span class="badge ${badgeClass}">${asset.access_level}</span>
                    </div>
                    <div class="data-item-details">
                        <span class="data-item-type">${typeLabels[asset.type] || asset.type}</span>
                        <span>ID: ${asset.id}</span>
                        <br>
                        <span>URL: <a href="${asset.url}" target="_blank">${asset.url.substring(0, 40)}...</a></span>
                    </div>
                </div>
            `;
        }).join('');
    }
}

async function loadAuthorizations() {
    const result = await apiRequest('/api/authorizations');
    if (result) {
        const auths = result.authorizations || [];
        const authList = document.getElementById('authList');
        const tokenAuthSelect = document.getElementById('tokenAuthId');
        
        tokenAuthSelect.innerHTML = '<option value="">选择授权</option>';
        
        if (auths.length === 0) {
            authList.innerHTML = '<div class="empty-state">暂无授权记录</div>';
            return;
        }
        
        authList.innerHTML = auths.map(auth => {
            const isExpired = auth.expires_at && new Date(auth.expires_at) < new Date();
            const statusClass = isExpired ? 'badge-expired' : 'badge-active';
            const statusText = isExpired ? '已过期' : '有效';
            
            tokenAuthSelect.innerHTML += `<option value="${auth.id}">${auth.user_id} -> ${auth.asset_id}</option>`;
            
            return `
                <div class="data-item">
                    <div class="data-item-header">
                        <span class="data-item-title">用户: ${auth.user_id}</span>
                        <span class="badge ${statusClass}">${statusText}</span>
                    </div>
                    <div class="data-item-details">
                        <span><strong>授权ID:</strong> ${auth.id}</span>
                        <span><strong>资产ID:</strong> ${auth.asset_id}</span>
                        <br>
                        <span><strong>剩余访问:</strong> ${auth.remaining_visits !== null ? auth.remaining_visits : '不限'}</span>
                        <span><strong>设备绑定:</strong> ${auth.device_bound ? '是' : '否'}</span>
                        <br>
                        <span><strong>有效期:</strong> ${auth.expires_at || '永久'}</span>
                    </div>
                </div>
            `;
        }).join('');
    }
}

async function loadLogs() {
    const result = await apiRequest('/api/logs');
    if (result) {
        const logs = result.logs || [];
        const logsList = document.getElementById('logsList');
        
        if (logs.length === 0) {
            logsList.innerHTML = '<div class="empty-state">暂无访问日志</div>';
            return;
        }
        
        logsList.innerHTML = logs.map(log => `
            <div class="log-item">
                <div class="log-time">🕐 ${log.time}</div>
                <div class="log-details">
                    <strong>${log.user_id}</strong> 访问了 <strong>${log.asset_name}</strong>
                    <br>
                    <span style="color: #999; font-size: 11px;">IP: ${log.ip} | 令牌: ${log.token}</span>
                </div>
            </div>
        `).join('');
    }
}

function copyText(text) {
    navigator.clipboard.writeText(text).then(() => {
        showToast('已复制到剪贴板！');
    });
}
