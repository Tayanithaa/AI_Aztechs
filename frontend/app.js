// Multi-Agent SOC Dashboard - JavaScript Logic
// Connects to FastAPI backend running Member 1 + Member 2 agents

const API_BASE = 'http://localhost:8000';

let allIncidents = [];
let currentTab = 'dashboard';

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    initTabs();
    initFileUpload();
    initFilters();
    loadDashboard();
    
    // Auto-refresh every 30 seconds
    setInterval(loadDashboard, 30000);
    
    document.getElementById('refresh-btn').addEventListener('click', loadDashboard);
});

// Tab switching
function initTabs() {
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const tabName = btn.dataset.tab;
            switchTab(tabName);
        });
    });
}

function switchTab(tabName) {
    // Update buttons
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.tab === tabName);
    });
    
    // Update content
    document.querySelectorAll('.tab-content').forEach(content => {
        content.classList.toggle('active', content.id === `${tabName}-tab`);
    });
    
    currentTab = tabName;
    
    // Load data for the tab
    if (tabName === 'incidents') {
        loadIncidents();
    }
}

// Load dashboard data
async function loadDashboard() {
    try {
        const response = await fetch(`${API_BASE}/incidents`);
        if (!response.ok) throw new Error('Backend not available');
        
        allIncidents = await response.json();
        updateDashboardStats(allIncidents);
        updateCharts(allIncidents);
        
        if (currentTab === 'incidents') {
            displayIncidents(allIncidents);
        }
    } catch (error) {
        console.error('Failed to load dashboard:', error);
        showNotification('Backend not available. Please start the FastAPI server.', 'error');
    }
}

// Update dashboard statistics
function updateDashboardStats(incidents) {
    const total = incidents.length;
    const highSeverity = incidents.filter(i => i.severity === 'HIGH').length;
    const mediumSeverity = incidents.filter(i => i.severity === 'MEDIUM').length;
    const lowSeverity = incidents.filter(i => i.severity === 'LOW').length;
    const criticalActions = incidents.filter(i => i.action_priority === 1).length;
    
    const avgConfidence = incidents.length > 0
        ? (incidents.reduce((sum, i) => sum + (i.avg_confidence || 0), 0) / incidents.length * 100).toFixed(1)
        : 0;
    
    document.getElementById('total-incidents').textContent = total;
    document.getElementById('high-severity').textContent = highSeverity;
    document.getElementById('avg-confidence').textContent = `${avgConfidence}%`;
    document.getElementById('critical-actions').textContent = criticalActions;
    
    document.getElementById('high-count').textContent = highSeverity;
    document.getElementById('medium-count').textContent = mediumSeverity;
    document.getElementById('low-count').textContent = lowSeverity;
}

// Update charts
function updateCharts(incidents) {
    // Threat type distribution
    const threatCounts = {};
    incidents.forEach(incident => {
        const threat = incident.threat_type || 'unknown';
        threatCounts[threat] = (threatCounts[threat] || 0) + 1;
    });
    
    const threatList = document.getElementById('threat-distribution');
    threatList.innerHTML = '';
    
    if (Object.keys(threatCounts).length === 0) {
        threatList.innerHTML = '<p class="no-data">No threat data available</p>';
    } else {
        Object.entries(threatCounts).sort((a, b) => b[1] - a[1]).forEach(([threat, count]) => {
            const item = document.createElement('div');
            item.className = 'threat-item';
            item.innerHTML = `
                <span class="threat-name">${threat.replace('_', ' ').toUpperCase()}</span>
                <span class="threat-count">${count}</span>
            `;
            threatList.appendChild(item);
        });
    }
}

// Load and display incidents
async function loadIncidents() {
    if (allIncidents.length === 0) {
        await loadDashboard();
    } else {
        displayIncidents(allIncidents);
    }
}

function displayIncidents(incidents) {
    const tbody = document.getElementById('incidents-body');
    tbody.innerHTML = '';
    
    if (incidents.length === 0) {
        tbody.innerHTML = '<tr><td colspan="9" class="no-data">No incidents to display. Upload logs to analyze.</td></tr>';
        return;
    }
    
    incidents.forEach(incident => {
        const row = document.createElement('tr');
        row.innerHTML = `
            <td><code>${incident.source_ip}</code></td>
            <td><span class="badge badge-threat">${(incident.threat_type || '').replace('_', ' ').toUpperCase()}</span></td>
            <td><span class="badge badge-${incident.severity.toLowerCase()}">${incident.severity}</span></td>
            <td><span class="badge badge-count">${incident.alert_count}</span></td>
            <td><span class="badge badge-confidence">${(incident.avg_confidence * 100).toFixed(1)}%</span></td>
            <td><small>${incident.ti_category || 'N/A'}</small></td>
            <td><span class="badge badge-action">${incident.primary_action}</span></td>
            <td><span class="badge badge-priority-${incident.action_priority}">${getPriorityLabel(incident.action_priority)}</span></td>
            <td><small>${formatTimestamp(incident.time_window)}</small></td>
        `;
        tbody.appendChild(row);
    });
}

function getPriorityLabel(priority) {
    const labels = { 1: 'Critical', 2: 'High', 3: 'Medium' };
    return labels[priority] || 'Low';
}

function formatTimestamp(timestamp) {
    if (!timestamp) return 'N/A';
    const date = new Date(timestamp);
    return date.toLocaleString();
}

// Filters
function initFilters() {
    const severityFilter = document.getElementById('severity-filter');
    const searchInput = document.getElementById('search-input');
    
    severityFilter.addEventListener('change', applyFilters);
    searchInput.addEventListener('input', applyFilters);
}

function applyFilters() {
    const severity = document.getElementById('severity-filter').value;
    const search = document.getElementById('search-input').value.toLowerCase();
    
    let filtered = allIncidents;
    
    if (severity) {
        filtered = filtered.filter(i => i.severity === severity);
    }
    
    if (search) {
        filtered = filtered.filter(i => 
            (i.source_ip || '').toLowerCase().includes(search) ||
            (i.threat_type || '').toLowerCase().includes(search)
        );
    }
    
    displayIncidents(filtered);
}

// File upload
function initFileUpload() {
    const fileInput = document.getElementById('file-input');
    const uploadBox = document.getElementById('upload-box');
    const uploadBtn = document.getElementById('upload-btn');
    
    fileInput.addEventListener('change', handleFileSelect);
    uploadBtn.addEventListener('click', uploadFile);
    
    // Drag and drop
    uploadBox.addEventListener('dragover', (e) => {
        e.preventDefault();
        uploadBox.classList.add('drag-over');
    });
    
    uploadBox.addEventListener('dragleave', () => {
        uploadBox.classList.remove('drag-over');
    });
    
    uploadBox.addEventListener('drop', (e) => {
        e.preventDefault();
        uploadBox.classList.remove('drag-over');
        
        const files = e.dataTransfer.files;
        if (files.length > 0 && files[0].name.endsWith('.csv')) {
            fileInput.files = files;
            handleFileSelect();
        }
    });
}

function handleFileSelect() {
    const file = document.getElementById('file-input').files[0];
    if (!file) return;
    
    if (!file.name.endsWith('.csv')) {
        showNotification('Please select a CSV file', 'error');
        return;
    }
    
    document.getElementById('file-name').textContent = `${file.name} (${(file.size / 1024).toFixed(2)} KB)`;
    document.getElementById('file-info').style.display = 'flex';
}

async function uploadFile() {
    const fileInput = document.getElementById('file-input');
    const file = fileInput.files[0];
    
    if (!file) {
        showNotification('Please select a file first', 'error');
        return;
    }
    
    const progressContainer = document.getElementById('upload-progress');
    const progressFill = document.getElementById('progress-fill');
    const progressText = document.getElementById('progress-text');
    const resultBox = document.getElementById('upload-result');
    
    progressContainer.style.display = 'block';
    resultBox.style.display = 'none';
    progressFill.style.width = '0%';
    
    try {
        // Simulate progress
        progressFill.style.width = '30%';
        progressText.textContent = 'Uploading file...';
        
        const formData = new FormData();
        formData.append('file', file);
        
        const response = await fetch(`${API_BASE}/analyze_logs`, {
            method: 'POST',
            body: formData
        });
        
        progressFill.style.width = '70%';
        progressText.textContent = 'Running BERT → Correlation → TI → Response pipeline...';
        
        if (!response.ok) {
            throw new Error(`Upload failed: ${response.statusText}`);
        }
        
        const result = await response.json();
        
        progressFill.style.width = '100%';
        progressText.textContent = 'Analysis complete!';
        
        setTimeout(() => {
            progressContainer.style.display = 'none';
            resultBox.style.display = 'block';
            resultBox.className = 'result-box success';
            resultBox.innerHTML = `
                <h4>✅ Analysis Complete!</h4>
                <p>File: <strong>${file.name}</strong></p>
                <p>Incidents detected: <strong>${result.incidents_count || 0}</strong></p>
                <p>Pipeline: BERT Detection → Correlation → TI Enrichment → Response Recommendations</p>
                <button class="btn-primary" onclick="switchTab('incidents')">View Incidents</button>
            `;
            
            // Reload dashboard
            loadDashboard();
            showNotification('File analyzed successfully!', 'success');
            
            // Reset upload
            fileInput.value = '';
            document.getElementById('file-info').style.display = 'none';
        }, 1000);
        
    } catch (error) {
        console.error('Upload error:', error);
        progressContainer.style.display = 'none';
        resultBox.style.display = 'block';
        resultBox.className = 'result-box error';
        resultBox.innerHTML = `
            <h4>❌ Upload Failed</h4>
            <p>${error.message}</p>
            <p>Make sure the FastAPI backend is running on port 8000.</p>
        `;
        showNotification('Upload failed. Check backend connection.', 'error');
    }
}

// Notifications
function showNotification(message, type = 'info') {
    const notification = document.getElementById('notification');
    notification.textContent = message;
    notification.className = `notification show ${type}`;
    
    setTimeout(() => {
        notification.classList.remove('show');
    }, 5000);
}
