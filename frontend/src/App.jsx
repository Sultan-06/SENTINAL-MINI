import { useRef, useState } from 'react'
import './App.css'
import {
  MESSAGE_EXAMPLES,
  LINK_EXAMPLES,
  buildMessageHeuristicResult,
  buildLinkHeuristicResult,
  generateSamplePhotoCanvas,
} from './clearCheckLogic'

const API_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/+$/, '')

async function postDetectEndpoint(endpoint, body) {
  const isFormData = typeof FormData !== 'undefined' && body instanceof FormData
  const controller = new AbortController()
  const timeoutId = window.setTimeout(() => controller.abort(), isFormData ? 60000 : 30000)

  try {
    const response = await fetch(`${API_URL}${endpoint}`, {
      method: 'POST',
      ...(isFormData ? {} : { headers: { 'Content-Type': 'application/json' } }),
      body: isFormData ? body : JSON.stringify(body),
      signal: controller.signal,
    })

    if (!response.ok) {
      let detail = `Backend returned an error (${response.status}).`
      try {
        const errorBody = await response.json()
        if (typeof errorBody?.detail === 'string') {
          detail = errorBody.detail
        } else if (Array.isArray(errorBody?.detail) && errorBody.detail[0]?.msg) {
          detail = errorBody.detail[0].msg
        }
      } catch {
        // Ignore invalid JSON error bodies
      }
      throw new Error(detail)
    }

    return await response.json()
  } catch (error) {
    if (error?.name === 'AbortError') {
      throw new Error(`Request timed out while waiting for ${API_URL}. Please check if the backend server is responding.`)
    }
    if (error instanceof TypeError) {
      throw new Error(`Backend server is offline or unreachable at ${API_URL}. Make sure FastAPI is running on port 8000.`)
    }
    throw error
  } finally {
    window.clearTimeout(timeoutId)
  }
}

const SCAM_HIGHLIGHT_PATTERN =
  /(https?:\/\/\S+|www\.\S+|\b(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd|ow\.ly|cutt\.ly|shorturl\.at)\S*|\b(?:urgent(?:ly)?|immediately|act now|blocked|suspended|deactivated|frozen|expired|kyc|re-?kyc|pan(?:\s+card)?|aadhaar|aadhar|upi\s*pin|mpin|cvv|otp|lottery|lucky\s*draw|jackpot|prize|congratulations|cashback|part[- ]?time\s+job|processing\s+fee|registration\s+fee|midnight)\b)/gi

function extractHighlightPhrases(text) {
  const matches = text.match(SCAM_HIGHLIGHT_PATTERN) || []
  return [...new Set(matches.map((item) => item.toLowerCase()))]
}

function mapSmishingResponseToResult(text, data) {
  const verdict = String(data?.verdict || 'SAFE').toUpperCase()
  const riskLevel = String(data?.risk_level || (verdict === 'SCAM' ? 'HIGH' : 'LOW')).toUpperCase()
  const confidence = Number.isFinite(Number(data?.confidence)) ? Number(data.confidence) : 0
  const scamProbability = Number.isFinite(Number(data?.scam_probability)) ? Number(data.scam_probability) : 0
  const reasons = Array.isArray(data?.reasons) && data.reasons.length > 0
    ? data.reasons
    : ['Message analysis completed.']

  let status = 'safe'
  let title = 'Looks Safe'
  let subtitle = 'The AI model found no strong scam or smishing warning signs in this message.'
  let advice = 'This message looks genuine. Even so, never share your OTP, UPI PIN, CVV, or passwords with anyone.'

  if (riskLevel === 'HIGH' || (verdict === 'SCAM' && riskLevel !== 'MEDIUM')) {
    status = 'danger'
    title = 'Likely a Scam'
    subtitle = 'Our DistilBERT scam detector flagged high-risk smishing patterns in this message.'
    advice = "Do not reply, tap any links, or share OTPs, KYC details, PINs, or money. If you're unsure, contact the company using its official app or helpline."
  } else if (riskLevel === 'MEDIUM') {
    status = 'caution'
    title = verdict === 'SCAM' ? 'Suspicious Message' : 'Be Careful'
    subtitle = verdict === 'SCAM'
      ? 'Our AI model detected possible scam signals worth double-checking before you act.'
      : 'Some signals look borderline. Verify the sender before taking any action.'
    advice = 'Pause before replying or clicking anything. Verify this request directly through the official website, app, or customer care number.'
  }

  return {
    type: 'message',
    status,
    title,
    subtitle,
    confidence,
    verdict,
    riskLevel,
    scamProbability,
    originalText: text,
    matchedPhrases: verdict === 'SAFE' && riskLevel === 'LOW' ? [] : extractHighlightPhrases(text),
    reasons,
    advice,
  }
}

function mapUrlResponseToResult(rawUrl, data) {
  const verdict = String(data?.verdict || 'SAFE').toUpperCase()
  const riskLevel = String(data?.risk_level || (verdict === 'PHISHING' ? 'HIGH' : 'LOW')).toUpperCase()
  const confidence = Number.isFinite(Number(data?.confidence)) ? Number(data.confidence) : 0
  const phishingProbability = Number.isFinite(Number(data?.phishing_probability)) ? Number(data.phishing_probability) : 0
  const modelProbability = Number.isFinite(Number(data?.model_probability)) ? Number(data.model_probability) : 0
  const analyzedUrl = data?.analyzed_url || rawUrl
  const checksData = data?.checks || {}
  const domain = checksData.domain || rawUrl
  const isHttps = Boolean(checksData.is_https)
  const sslValid = checksData.ssl_valid
  const dnsResolves = Boolean(checksData.dns_resolves)
  const domainAgeDays = typeof checksData.domain_age_days === 'number' ? checksData.domain_age_days : null
  const hasIpAddress = Boolean(checksData.has_ip_address)
  const isShortened = Boolean(checksData.is_shortened)
  const urlLength = typeof checksData.url_length === 'number' ? checksData.url_length : analyzedUrl.length
  const reasons = Array.isArray(data?.reasons) && data.reasons.length > 0
    ? data.reasons
    : ['URL analysis completed.']

  let status = 'safe'
  let title = 'Looks Safe'
  let subtitle = 'URLBERT AI and live domain checks found no common phishing indicators.'
  let advice = 'This website looks trustworthy. Still, always check the address bar carefully before signing in or entering card details.'

  if (riskLevel === 'HIGH' || (verdict === 'PHISHING' && riskLevel !== 'MEDIUM')) {
    status = 'danger'
    title = 'Likely a Phishing Link'
    subtitle = 'Our hybrid URLBERT AI and domain inspection flagged strong signs of a phishing link.'
    advice = 'Do not open this link or enter any login, OTP, or banking details. Open the company’s official website or app directly instead.'
  } else if (riskLevel === 'MEDIUM') {
    status = 'caution'
    title = verdict === 'PHISHING' ? 'Suspicious Link' : 'Be Careful'
    subtitle = verdict === 'PHISHING'
      ? 'This link triggered warning signals worth verifying before opening.'
      : 'Some domain or link signals could not be fully verified — proceed cautiously.'
    advice = 'Only open this link if you completely trust who sent it, and never enter passwords or financial details on unfamiliar pages.'
  }

  const urlBadges = [
    {
      label: 'HTTPS',
      status: isHttps ? 'safe' : 'danger',
      text: isHttps ? 'HTTPS Encrypted' : 'No HTTPS',
    },
    {
      label: 'SSL',
      status: sslValid === true ? 'safe' : sslValid === false ? 'danger' : 'caution',
      text: sslValid === true ? 'SSL Valid' : sslValid === false ? 'SSL Invalid' : 'SSL Unverified',
    },
    {
      label: 'Age',
      status: domainAgeDays === null ? 'caution' : domainAgeDays < 30 ? 'danger' : domainAgeDays > 365 ? 'safe' : 'caution',
      text: domainAgeDays !== null ? `Age: ${domainAgeDays}d` : 'Age: Unknown',
    },
    {
      label: 'DNS',
      status: dnsResolves ? 'safe' : 'caution',
      text: dnsResolves ? 'DNS Active' : 'DNS Unresolved',
    },
  ]

  if (hasIpAddress) {
    urlBadges.push({ label: 'IP', status: 'danger', text: 'Raw IP Host' })
  }
  if (isShortened) {
    urlBadges.push({ label: 'Shortener', status: 'caution', text: 'Shortened Link' })
  }

  const checks = [
    {
      label: 'Website Security (HTTPS & SSL)',
      status: sslValid === false ? 'danger' : isHttps && sslValid === true ? 'safe' : !isHttps ? 'danger' : 'caution',
      text: !isHttps
        ? 'Link uses unencrypted HTTP instead of HTTPS'
        : sslValid === true
          ? 'Encrypted HTTPS with a valid, non-expired SSL certificate'
          : sslValid === false
            ? 'HTTPS SSL certificate failed validation or port 443 refused connection'
            : 'Uses HTTPS, but live SSL verification timed out or was skipped',
    },
    {
      label: 'Domain Age & DNS',
      status: domainAgeDays !== null && domainAgeDays < 30
        ? 'danger'
        : !dnsResolves || domainAgeDays === null || domainAgeDays <= 365
          ? 'caution'
          : 'safe',
      text: !dnsResolves
        ? 'Domain did not resolve in DNS (analyzed via URL pattern model)'
        : domainAgeDays !== null
          ? `Domain resolves in DNS and was registered ${domainAgeDays} days ago`
          : 'Domain resolves in DNS (RDAP registration age unavailable)',
    },
    {
      label: 'URL Structure & AI Pattern',
      status: verdict === 'PHISHING'
        ? (riskLevel === 'HIGH' ? 'danger' : 'caution')
        : (hasIpAddress || isShortened ? 'caution' : 'safe'),
      text: `URL length ${urlLength} chars • AI model phishing score ${(modelProbability * 100).toFixed(1)}%${isShortened ? ' • Shortened URL' : ''}${hasIpAddress ? ' • Raw IP address' : ''}`,
    },
  ]

  return {
    type: 'link',
    status,
    title,
    subtitle,
    confidence,
    verdict,
    riskLevel,
    phishingProbability,
    modelProbability,
    originalUrl: analyzedUrl,
    realDomain: domain,
    urlBadges,
    checks,
    reasons,
    advice,
  }
}

function mapImageResponseToResult(photo, data) {
  const verdict = String(data?.verdict || 'AUTHENTIC').toUpperCase()
  const riskLevel = String(data?.risk_level || 'LOW').toUpperCase()
  const confidence = Number.isFinite(Number(data?.confidence)) ? Number(data.confidence) : 0
  const rawScores = data?.class_scores || {}
  const scoreEntries = Object.entries(rawScores).map(([label, val]) => ({
    label,
    score: Number.isFinite(Number(val)) ? Number(val) : 0,
  }))
  const aiDeepfakeScore = Number.isFinite(Number(rawScores['AI / Deepfake']))
    ? Number(rawScores['AI / Deepfake'])
    : Math.max(
        Number.isFinite(Number(rawScores.AI)) ? Number(rawScores.AI) : 0,
        Number.isFinite(Number(rawScores.Deepfake)) ? Number(rawScores.Deepfake) : 0,
      )
  const realScore = Number.isFinite(Number(rawScores.Real)) ? Number(rawScores.Real) : 0
  const exif = data?.exif_summary || {}
  const elaScore = Number.isFinite(Number(data?.ela_score)) ? Number(data.ela_score) : 0
  const elaHeatmapUrl = data?.ela_heatmap_base64
    ? (String(data.ela_heatmap_base64).startsWith('data:')
      ? String(data.ela_heatmap_base64)
      : `data:image/png;base64,${data.ela_heatmap_base64}`)
    : null
  const reasons = Array.isArray(data?.reasons) && data.reasons.length > 0
    ? data.reasons
    : ['Image forensics analysis completed.']

  let status = 'safe'
  let title = 'Looks Authentic & Real'
  let subtitle = 'OpenFake SwinV2 vision forensics indicates a genuine photograph.'
  let advice = 'This image appears authentic. Still verify the source context before relying on it for urgent financial or news claims.'

  if (riskLevel === 'HIGH' || verdict.includes('AI-GENERATED') || verdict.includes('DEEPFAKE')) {
    status = riskLevel === 'HIGH' ? 'danger' : 'caution'
    title = verdict === 'DEEPFAKE' ? 'Likely a Deepfake' : 'Likely AI-Generated / Deepfake'
    subtitle = 'Our OpenFake SwinV2 model and/or generator metadata detected synthetic AI or deepfake patterns.'
    advice = 'Treat this image as synthetic media and avoid relying on it as real photographic proof or identity verification.'
  } else if (riskLevel === 'MEDIUM' || verdict === 'SUSPICIOUS') {
    status = 'caution'
    title = 'Be Careful — Suspicious Signals'
    subtitle = 'Our OpenFake SwinV2 model flagged borderline synthetic patterns worth double-checking.'
    advice = 'Verify where this image came from before trusting it for anything important.'
  }

  const visionState = status === 'danger' ? 'danger' : status === 'caution' ? 'caution' : 'safe'
  const visionNote = verdict === 'AUTHENTIC'
    ? `Real ${realScore.toFixed(1)}%`
    : `AI / Deepfake ${aiDeepfakeScore.toFixed(1)}%`

  const exifState = exif.ai_signature_found ? 'danger' : exif.camera ? 'safe' : 'caution'
  const exifNote = exif.ai_signature_found
    ? `AI Tag: ${exif.ai_signature_found}`
    : exif.camera
      ? exif.camera
      : exif.software
        ? `Editor: ${exif.software}`
        : 'Metadata stripped'

  const elaState = elaScore >= 55 ? 'caution' : 'safe'
  const elaNote = `Score ${elaScore.toFixed(1)} / 100`

  return {
    type: 'photo',
    status,
    title,
    subtitle,
    confidence,
    verdict,
    riskLevel,
    classScoreEntries: scoreEntries,
    exifSummary: exif,
    elaScore,
    elaHeatmapUrl,
    imageUrl: photo.dataUrl,
    fileName: photo.fileName,
    pills: [
      { label: 'OpenFake SwinV2 Vision', state: visionState, note: visionNote },
      { label: 'EXIF & Metadata', state: exifState, note: exifNote },
      { label: 'ELA Compression Map', state: elaState, note: elaNote },
    ],
    reasons,
    advice,
  }
}

const tabConfig = {
  message: { label: 'Check a Message', icon: 'message' },
  link: { label: 'Check a Link', icon: 'link' },
  photo: { label: 'Check a Photo', icon: 'photo' },
}

function Icon({ name, className = 'w-5 h-5' }) {
  const paths = {
    shield: <><path d="M12 3.25l7 3v5.15c0 4.65-2.95 8.75-7 9.85-4.05-1.1-7-5.2-7-9.85V6.25l7-3z" /><path d="M9.25 12.25l1.9 1.9 3.7-3.9" /></>,
    lock: <><path d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" /></>,
    message: <path d="M8 10h.01M12 10h.01M16 10h.01M9 16H5a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v8a2 2 0 01-2 2h-5l-5 5v-5z" />,
    link: <path d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1" />,
    photo: <path d="M4 16l4.586-4.586a2 2 0 012.828 0L16 16m-2-2l1.586-1.586a2 2 0 012.828 0L20 14m-6-6h.01M6 20h12a2 2 0 002-2V6a2 2 0 00-2-2H6a2 2 0 00-2 2v12a2 2 0 002 2z" />,
    upload: <path d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-8l-4-4m0 0L8 8m4-4v12" />,
    search: <path d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />,
    back: <path d="M10 19l-7-7m0 0l7-7m-7 7h18" />,
    close: <path d="M6 18L18 6M6 6l12 12" />,
    check: <path d="M5 13l4 4L19 7" />,
    warning: <path d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />,
    danger: <path d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />,
    info: <path d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />,
  }
  return <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{paths[name]}</svg>
}

function App() {
  const [activeTab, setActiveTab] = useState('message')
  const [messageText, setMessageText] = useState('')
  const [messageError, setMessageError] = useState('')
  const [linkUrl, setLinkUrl] = useState('')
  const [linkError, setLinkError] = useState('')
  const [selectedPhoto, setSelectedPhoto] = useState({ dataUrl: null, fileName: '', sampleType: null, rawFile: null })
  const [photoError, setPhotoError] = useState('')
  const [photoPreviewMode, setPhotoPreviewMode] = useState('split')
  const [view, setView] = useState('input')
  const [loadingTitle, setLoadingTitle] = useState('')
  const [result, setResult] = useState(null)
  const [privacyOpen, setPrivacyOpen] = useState(false)
  const [toasts, setToasts] = useState([])
  const [dragging, setDragging] = useState(false)
  const [recentChecks, setRecentChecks] = useState(() => [
    { id: 'seed-1', type: 'message', snippet: MESSAGE_EXAMPLES.delivery, result: buildMessageHeuristicResult(MESSAGE_EXAMPLES.delivery) },
    { id: 'seed-2', type: 'link', snippet: LINK_EXAMPLES.bank, result: buildLinkHeuristicResult(LINK_EXAMPLES.bank) },
  ])
  const fileInputRef = useRef(null)
  const checkerRef = useRef(null)

  const showToast = (message) => {
    const id = Date.now()
    setToasts((items) => [...items, { id, message }])
    window.setTimeout(() => setToasts((items) => items.filter((item) => item.id !== id)), 3000)
  }

  const saveRecent = (type, snippet, newResult) => {
    setRecentChecks((items) => [{ id: `chk-${Date.now()}`, type, snippet, result: newResult }, ...items].slice(0, 8))
  }

  const switchTab = (tab) => {
    setActiveTab(tab)
    setMessageError('')
    setLinkError('')
    setPhotoError('')
    setView('input')
  }

  const resetToInput = () => {
    setMessageError('')
    setLinkError('')
    setPhotoError('')
    setView('input')
  }
  const resetToHome = (event) => {
    event?.preventDefault?.()
    resetToInput()
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  const runMessageCheck = async (text = messageText) => {
    const clean = text.trim()
    if (!clean) return showToast('Please paste a message or try one of the examples first.')
    setMessageText(clean)
    setMessageError('')
    setLoadingTitle('Analyzing message with our scam detection AI...')
    setView('loading')

    try {
      const data = await postDetectEndpoint('/api/detect-smishing', { text: clean })
      const newResult = mapSmishingResponseToResult(clean, data)
      saveRecent('message', clean, newResult)
      setResult(newResult)
      setView('result')
    } catch (error) {
      const friendlyMessage = error?.message || 'Unable to analyze this message right now. Please try again.'
      setMessageError(friendlyMessage)
      setView('input')
      showToast(friendlyMessage)
    }
  }

  const runLinkCheck = async (url = linkUrl) => {
    const clean = url.trim()
    if (!clean) return showToast('Please paste a website link or try an example first.')
    setLinkUrl(clean)
    setLinkError('')
    setLoadingTitle('Inspecting link with URLBERT AI & live domain checks...')
    setView('loading')

    try {
      const data = await postDetectEndpoint('/api/detect-url', { url: clean })
      const newResult = mapUrlResponseToResult(clean, data)
      saveRecent('link', clean, newResult)
      setResult(newResult)
      setView('result')
    } catch (error) {
      const friendlyMessage = error?.message || 'Unable to analyze this link right now. Please try again.'
      setLinkError(friendlyMessage)
      setView('input')
      showToast(friendlyMessage)
    }
  }

  const runPhotoCheck = async (photo = selectedPhoto) => {
    if (!photo.dataUrl) return showToast('Please choose a photo or try one of the sample photos first.')
    setPhotoError('')
    setPhotoPreviewMode('split')
    setLoadingTitle('Running OpenFake SwinV2, EXIF metadata, and ELA forensics...')
    setView('loading')

    try {
      let uploadFile = photo.rawFile
      if (!uploadFile) {
        const blobRes = await fetch(photo.dataUrl)
        const blob = await blobRes.blob()
        const safeName = photo.fileName || 'sample.png'
        uploadFile = new File([blob], safeName, { type: blob.type || 'image/png' })
      }
      const formData = new FormData()
      formData.append('file', uploadFile)

      const data = await postDetectEndpoint('/api/detect-image', formData)
      const newResult = mapImageResponseToResult(photo, data)
      saveRecent('photo', photo.fileName, newResult)
      setResult(newResult)
      setView('result')
    } catch (error) {
      const friendlyMessage = error?.message || 'Unable to analyze this image right now. Please try again.'
      setPhotoError(friendlyMessage)
      setView('input')
      showToast(friendlyMessage)
    }
  }

  const trySamplePhoto = (type) => {
    const dataUrl = generateSamplePhotoCanvas(type)
    const fileName = type === 'ai' ? 'sample-ai-portrait.png' : 'sample-mountain-sunrise.png'
    const photo = { dataUrl, fileName, sampleType: type, rawFile: null }
    setPhotoError('')
    setSelectedPhoto(photo)
    runPhotoCheck(photo)
  }

  const loadPhotoFile = (file) => {
    if (!file) return
    if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) {
      return showToast('Please pick a JPG, PNG, or WEBP image file.')
    }
    if (file.size > 10 * 1024 * 1024) {
      return showToast('Please choose an image smaller than 10 MB.')
    }
    setPhotoError('')
    const reader = new FileReader()
    reader.onload = (event) => setSelectedPhoto({ dataUrl: event.target.result, fileName: file.name, sampleType: null, rawFile: file })
    reader.readAsDataURL(file)
  }

  const restoreRecent = (item) => {
    setActiveTab(item.type)
    setPhotoPreviewMode('split')
    setResult(item.result)
    setView('result')
    checkerRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  const palette = result ? {
    safe: { banner: 'bg-safe-bg border-safe-border text-safe-text', icon: 'bg-white text-safe-text border border-safe-border', bar: 'bg-safe-text', advice: 'bg-safe-bg/60 border-safe-border', iconName: 'check' },
    caution: { banner: 'bg-caution-bg border-caution-border text-caution-text', icon: 'bg-white text-caution-text border border-caution-border', bar: 'bg-caution-text', advice: 'bg-caution-bg/70 border-caution-border', iconName: 'warning' },
    danger: { banner: 'bg-danger-bg border-danger-border text-danger-text', icon: 'bg-white text-danger-text border border-danger-border', bar: 'bg-danger-text', advice: 'bg-danger-bg/70 border-danger-border', iconName: 'danger' },
  }[result.status] : null

  const renderMessageSpecific = () => {
    if (!result) return null
    const unique = [...new Set(result.matchedPhrases || [])]
    let parts = [result.originalText]
    if (unique.length > 0) {
      const escaped = unique
        .sort((a, b) => b.length - a.length)
        .map((phrase) => {
          const safe = phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
          const prefix = /^\w/.test(phrase) ? '\\b' : ''
          const suffix = /\w$/.test(phrase) ? '\\b' : ''
          return `${prefix}${safe}${suffix}`
        })
      const matcher = new RegExp(`(${escaped.join('|')})`, 'gi')
      parts = result.originalText.split(matcher).map((segment, idx) =>
        idx % 2 === 1 ? (
          <span key={`${idx}-${segment}`} className={result.status === 'danger' ? 'highlight-danger' : 'highlight-caution'}>
            {segment}
          </span>
        ) : (
          segment
        ),
      )
    }
    return (
      <div className="rounded-2xl bg-white border border-hairline p-5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-display text-sm font-bold text-ink">Message you checked</h3>
          <span className="text-xs text-muted">
            {unique.length > 0
              ? 'Highlighted words show warning signs spotted in the text.'
              : result.verdict === 'SCAM'
                ? 'Flagged by our AI scam detection model.'
                : 'No suspicious words were flagged in this message.'}
          </span>
        </div>
        <p className="text-sm sm:text-base text-ink leading-relaxed bg-[#FAF9F7] p-4 rounded-xl border border-hairline break-words">{parts}</p>
      </div>
    )
  }

  const renderLinkSpecific = () => (
    <div className="rounded-2xl bg-white border border-hairline p-5 space-y-4">
      <div className="rounded-xl bg-[#FAF9F7] border border-hairline p-4">
        <div className="text-xs font-medium text-muted mb-1">Where this link actually goes</div>
        <div className="font-display text-base sm:text-lg font-bold text-ink break-all">{result.realDomain}</div>
        <div className="text-xs text-muted mt-1 break-all">{result.originalUrl}</div>
        {result.urlBadges?.length > 0 && (
          <div className="flex flex-wrap gap-2 mt-3">
            {result.urlBadges.map((badge) => (
              <span
                key={badge.label}
                className={`px-2.5 py-1 rounded-full text-xs font-semibold border ${
                  badge.status === 'safe'
                    ? 'bg-safe-bg text-safe-text border-safe-border'
                    : badge.status === 'caution'
                      ? 'bg-caution-bg text-caution-text border-caution-border'
                      : 'bg-danger-bg text-danger-text border-danger-border'
                }`}
              >
                {badge.text}
              </span>
            ))}
          </div>
        )}
      </div>
      <div className="px-1">
        {result.checks.map((check) => (
          <div key={check.label} className="flex items-center justify-between gap-3 py-3 border-b last:border-b-0 border-hairline">
            <div className="flex items-center gap-3">
              <span className={`w-6 h-6 rounded-full flex items-center justify-center shrink-0 ${check.status === 'safe' ? 'bg-safe-bg text-safe-text' : check.status === 'caution' ? 'bg-caution-bg text-caution-text' : 'bg-danger-bg text-danger-text'}`}>
                <Icon name={check.status === 'safe' ? 'check' : check.status === 'caution' ? 'info' : 'close'} className="w-3.5 h-3.5" />
              </span>
              <div><div className="text-sm font-semibold text-ink">{check.label}</div><div className="text-xs text-muted">{check.text}</div></div>
            </div>
          </div>
        ))}
      </div>
    </div>
  )

  const renderPhotoSpecific = () => {
    const hasHeatmap = Boolean(result.elaHeatmapUrl)
    const activeMode = hasHeatmap ? photoPreviewMode : 'original'
    const exif = result.exifSummary || {}
    return (
      <div className="rounded-2xl bg-white border border-hairline p-5 space-y-5">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="font-display text-sm font-bold text-ink">Visual &amp; ELA Forensics Comparison</h3>
              <p className="text-xs text-muted truncate max-w-md">{result.fileName}</p>
            </div>
            {hasHeatmap && (
              <div className="inline-flex rounded-xl bg-[#F3F4F6] p-1 border border-hairline">
                {[
                  ['split', 'Side-by-Side'],
                  ['original', 'Original'],
                  ['heatmap', 'ELA Heatmap'],
                ].map(([mode, label]) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setPhotoPreviewMode(mode)}
                    className={`px-3 py-1 rounded-lg text-xs font-semibold transition cursor-pointer ${
                      activeMode === mode ? 'bg-white text-ink shadow-subtle' : 'text-muted hover:text-ink'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            )}
          </div>

          {activeMode === 'split' && hasHeatmap ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="rounded-xl border border-hairline bg-[#FAF9F7] p-3 flex flex-col items-center">
                <span className="text-xs font-semibold text-muted mb-2 self-start">Uploaded Image</span>
                <img
                  src={result.imageUrl}
                  alt="Uploaded photo preview"
                  className="w-full max-h-56 object-contain rounded-lg border border-hairline bg-white"
                />
              </div>
              <div className="rounded-xl border border-hairline bg-[#FAF9F7] p-3 flex flex-col items-center">
                <div className="w-full flex items-center justify-between mb-2">
                  <span className="text-xs font-semibold text-muted">ELA Forensics Heatmap</span>
                  <span className="text-[11px] font-semibold text-ink">Score: {result.elaScore.toFixed(1)}/100</span>
                </div>
                <img
                  src={result.elaHeatmapUrl}
                  alt="OpenCV ELA Forensics Heatmap"
                  className="w-full max-h-56 object-contain rounded-lg border border-hairline bg-black/90"
                />
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-hairline bg-[#FAF9F7] p-3 flex flex-col items-center">
              <img
                src={activeMode === 'heatmap' && hasHeatmap ? result.elaHeatmapUrl : result.imageUrl}
                alt={activeMode === 'heatmap' ? 'OpenCV ELA Forensics Heatmap' : 'Uploaded photo preview'}
                className="w-full max-h-64 object-contain rounded-lg border border-hairline bg-white"
              />
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-12 gap-4 items-start">
          <div className="sm:col-span-6 space-y-2.5">
            {result.pills.map((pill) => (
              <div key={pill.label} className="rounded-xl border border-hairline bg-[#FAF9F7] p-3.5 flex items-center justify-between gap-3">
                <span className="text-sm font-semibold text-ink">{pill.label}</span>
                <span className={`px-2.5 py-1 rounded-full text-xs font-semibold border shrink-0 ${pill.state === 'safe' ? 'bg-safe-bg text-safe-text border-safe-border' : pill.state === 'caution' ? 'bg-caution-bg text-caution-text border-caution-border' : 'bg-danger-bg text-danger-text border-danger-border'}`}>{pill.note}</span>
              </div>
            ))}
          </div>

          <div className="sm:col-span-6 space-y-3">
            {result.classScoreEntries?.length > 0 && (
              <div className="rounded-xl border border-hairline bg-[#FAF9F7] p-3.5 space-y-2">
                <div className="text-xs font-semibold text-muted uppercase tracking-wide">Vision Probability Bars</div>
                <div className="space-y-2">
                  {result.classScoreEntries.map(({ label, score }) => {
                    const lower = label.toLowerCase()
                    const barColor = lower.includes('real')
                      ? 'bg-safe-text'
                      : lower.includes('deepfake') && !lower.includes('ai')
                        ? 'bg-caution-text'
                        : 'bg-danger-text'
                    return (
                      <div key={label} className="flex items-center gap-2.5 text-xs">
                        <span className="w-24 font-medium text-ink shrink-0">{label}</span>
                        <div className="flex-1 h-2 bg-gray-200/80 rounded-full overflow-hidden">
                          <div className={`h-full rounded-full transition-all duration-700 ${barColor}`} style={{ width: `${Math.min(100, Math.max(0, score))}%` }} />
                        </div>
                        <span className="w-12 text-right font-semibold text-ink">{score.toFixed(1)}%</span>
                      </div>
                    )
                  })}
                </div>
              </div>
            )}

            <div className="rounded-xl border border-hairline bg-[#FAF9F7] p-3.5 space-y-1.5 text-xs">
              <div className="font-semibold text-muted uppercase tracking-wide">EXIF &amp; Metadata Summary</div>
              {!exif.has_exif ? (
                <p className="text-ink/85">Metadata stripped (common in screenshots and social media downloads).</p>
              ) : (
                <div className="space-y-1 text-ink/90">
                  <div><span className="font-semibold">Camera model:</span> {exif.camera || 'Not recorded'}</div>
                  <div><span className="font-semibold">Software tag:</span> {exif.software || 'Not recorded'}</div>
                  {exif.ai_signature_found && (
                    <div className="text-danger-text font-semibold">AI signature: {exif.ai_signature_found}</div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-screen flex flex-col font-sans text-ink selection:bg-blue-100 selection:text-blue-900 overflow-x-hidden">
      <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2 max-w-sm w-full px-4 sm:px-0 pointer-events-none">
        {toasts.map((toast) => <div key={toast.id} className="pointer-events-auto bg-ink text-white text-sm px-4 py-3 rounded-2xl shadow-soft animate-gentle-in">{toast.message}</div>)}
      </div>

      <header className="sticky top-0 z-30 bg-[#FAF9F7]/90 backdrop-blur-md border-b border-hairline/80">
        <div className="max-w-4xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
          <button type="button" onClick={resetToHome} className="flex items-center gap-2.5 group focus:outline-none">
            <div className="w-9 h-9 rounded-xl bg-brand-soft border border-blue-100 flex items-center justify-center text-brand transition group-hover:scale-105"><Icon name="shield" className="w-5 h-5" /></div>
            <span className="font-display text-lg font-bold tracking-tight text-ink">ClearCheck</span>
          </button>
          <div className="flex items-center gap-3 sm:gap-5">
            <a href="#how-it-works" className="text-sm font-medium text-muted hover:text-ink transition py-2">How it works</a>
            <button type="button" onClick={() => setPrivacyOpen(true)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs sm:text-sm font-medium bg-white hover:bg-slate-50 text-ink border border-hairline shadow-subtle transition cursor-pointer">
              <Icon name="lock" className="w-3.5 h-3.5 text-safe-text" /><span>Privacy First</span>
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 w-full max-w-4xl mx-auto px-4 sm:px-6 pt-10 pb-16 sm:pt-14 sm:pb-20">
        <section className="text-center max-w-2xl mx-auto mb-8 sm:mb-10">
          <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-ink leading-tight">Not sure if it's real? Let's check together.</h1>
          <p className="mt-3.5 text-base sm:text-lg text-muted leading-relaxed">Paste a suspicious message, a link, or upload a photo. We'll explain if it's safe in plain English.</p>
        </section>

        <section ref={checkerRef} id="checker-card" className="max-w-[780px] mx-auto bg-white rounded-3xl border border-hairline shadow-soft p-5 sm:p-8 transition-all">
          <div className="bg-[#F3F4F6] p-1.5 rounded-2xl grid grid-cols-3 gap-1.5 mb-7" role="tablist" aria-label="Choose what to check">
            {Object.entries(tabConfig).map(([tab, config]) => (
              <button key={tab} type="button" onClick={() => switchTab(tab)} role="tab" aria-selected={activeTab === tab} className={`tab-pill flex flex-col sm:flex-row items-center justify-center gap-1.5 sm:gap-2 py-2.5 px-2 sm:px-4 rounded-xl text-xs sm:text-sm transition-all cursor-pointer ${activeTab === tab ? 'font-semibold bg-white text-ink shadow-subtle' : 'font-medium text-muted hover:text-ink'}`}>
                <Icon name={config.icon} className={`w-4 h-4 shrink-0 ${activeTab === tab ? 'text-brand' : 'text-muted'}`} /><span>{config.label}</span>
              </button>
            ))}
          </div>

          {view === 'input' && (
            <div className="animate-gentle-in">
              {activeTab === 'message' && (
                <div className="space-y-4">
                  <textarea value={messageText} onChange={(event) => { setMessageText(event.target.value); if (messageError) setMessageError('') }} rows="5" placeholder="Paste the text message, WhatsApp message, or email here..." className="w-full rounded-2xl bg-[#FAF9F7] border border-hairline focus:bg-white focus:border-brand focus:ring-4 focus:ring-blue-500/10 outline-none p-4 sm:p-5 text-base text-ink placeholder-gray-400 leading-relaxed transition resize-y" />
                  {messageError && (
                    <div role="alert" className="rounded-2xl bg-danger-bg border border-danger-border text-danger-text px-4 py-3 text-sm flex items-start gap-2.5">
                      <Icon name="danger" className="w-4 h-4 mt-0.5 shrink-0" />
                      <span>{messageError}</span>
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <span className="text-xs font-medium text-muted mr-1">Try an example:</span>
                    {[['otp','Urgent Bank OTP'],['prize','Fake Prize Message'],['delivery','Normal Delivery Update']].map(([key,label]) => <button key={key} type="button" onClick={() => runMessageCheck(MESSAGE_EXAMPLES[key])} className="px-3 py-1.5 rounded-full text-xs font-medium bg-[#FAF9F7] hover:bg-blue-50 text-ink hover:text-brand border border-hairline hover:border-blue-200 transition cursor-pointer">{label}</button>)}
                  </div>
                  <div className="pt-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <p className="text-xs text-muted">We'll look for sneaky wording, fake urgency, or hidden traps.</p>
                    <button type="button" onClick={() => runMessageCheck()} className="w-full sm:w-auto px-7 py-3 rounded-2xl bg-brand hover:bg-brand-hover active:scale-[0.99] text-white font-semibold text-sm sm:text-base shadow-sm transition cursor-pointer">Check Message</button>
                  </div>
                </div>
              )}

              {activeTab === 'link' && (
                <div className="space-y-4">
                  <div className="relative">
                    <div className="absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none text-gray-400"><Icon name="link" className="w-5 h-5" /></div>
                    <input value={linkUrl} onChange={(event) => { setLinkUrl(event.target.value); if (linkError) setLinkError('') }} onKeyDown={(event) => event.key === 'Enter' && runLinkCheck()} type="text" placeholder="Paste a website link (e.g., https://example.com)..." className="w-full pl-12 pr-4 py-4 rounded-2xl bg-[#FAF9F7] border border-hairline focus:bg-white focus:border-brand focus:ring-4 focus:ring-blue-500/10 outline-none text-base text-ink placeholder-gray-400 transition" />
                  </div>
                  {linkError && (
                    <div role="alert" className="rounded-2xl bg-danger-bg border border-danger-border text-danger-text px-4 py-3 text-sm flex items-start gap-2.5">
                      <Icon name="danger" className="w-4 h-4 mt-0.5 shrink-0" />
                      <span>{linkError}</span>
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <span className="text-xs font-medium text-muted mr-1">Try an example:</span>
                    {[['bank','Fake Bank Login'],['short','Suspicious Short Link'],['wiki','Official Wikipedia']].map(([key,label]) => <button key={key} type="button" onClick={() => runLinkCheck(LINK_EXAMPLES[key])} className="px-3 py-1.5 rounded-full text-xs font-medium bg-[#FAF9F7] hover:bg-blue-50 text-ink hover:text-brand border border-hairline hover:border-blue-200 transition cursor-pointer">{label}</button>)}
                  </div>
                  <div className="pt-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <p className="text-xs text-muted">Safe to paste — we check links without ever opening them on your device.</p>
                    <button type="button" onClick={() => runLinkCheck()} className="w-full sm:w-auto px-7 py-3 rounded-2xl bg-brand hover:bg-brand-hover active:scale-[0.99] text-white font-semibold text-sm sm:text-base shadow-sm transition cursor-pointer">Check Link</button>
                  </div>
                </div>
              )}

              {activeTab === 'photo' && (
                <div className="space-y-5">
                  <div
                    onClick={() => fileInputRef.current?.click()}
                    onDragEnter={(event) => { event.preventDefault(); setDragging(true) }}
                    onDragOver={(event) => event.preventDefault()}
                    onDragLeave={() => setDragging(false)}
                    onDrop={(event) => { event.preventDefault(); setDragging(false); loadPhotoFile(event.dataTransfer.files?.[0]) }}
                    className={`group relative rounded-2xl border-2 border-dashed ${dragging ? 'border-brand bg-blue-50/40' : 'border-[#D8DCE3]'} hover:border-brand bg-[#FAF9F7] hover:bg-blue-50/30 p-7 sm:p-9 text-center transition cursor-pointer flex flex-col items-center justify-center min-h-[210px]`}
                  >
                    <input ref={fileInputRef} type="file" accept="image/png,image/jpeg,image/webp" className="hidden" onChange={(event) => loadPhotoFile(event.target.files?.[0])} />
                    {!selectedPhoto.dataUrl ? (
                      <div className="space-y-3 pointer-events-none">
                        <div className="w-12 h-12 mx-auto rounded-2xl bg-white border border-hairline shadow-subtle flex items-center justify-center text-brand group-hover:scale-105 transition"><Icon name="upload" className="w-6 h-6" /></div>
                        <div><p className="text-sm sm:text-base font-medium text-ink">Drop a photo here, or click to browse from your device</p><p className="text-xs text-muted mt-1">Works with PNG, JPG, and WEBP photos</p></div>
                      </div>
                    ) : (
                      <div className="w-full flex flex-col items-center gap-3">
                        <img src={selectedPhoto.dataUrl} alt="Selected photo preview" className="max-h-48 w-auto rounded-xl object-contain border border-hairline shadow-subtle bg-white" />
                        <div className="flex items-center gap-2 text-xs text-muted"><span className="font-medium text-ink truncate max-w-[240px]">{selectedPhoto.fileName}</span><span>&bull;</span><span className="text-brand underline underline-offset-2">Click to choose another</span></div>
                      </div>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-medium text-muted mr-1">Or test with a sample photo:</span>
                    <button type="button" onClick={() => trySamplePhoto('ai')} className="px-3.5 py-1.5 rounded-full text-xs font-medium bg-[#FAF9F7] hover:bg-blue-50 text-ink hover:text-brand border border-hairline hover:border-blue-200 transition cursor-pointer">Try AI-Generated Sample</button>
                    <button type="button" onClick={() => trySamplePhoto('real')} className="px-3.5 py-1.5 rounded-full text-xs font-medium bg-[#FAF9F7] hover:bg-blue-50 text-ink hover:text-brand border border-hairline hover:border-blue-200 transition cursor-pointer">Try Real Photo Sample</button>
                  </div>
                  {photoError && (
                    <div role="alert" className="rounded-2xl bg-danger-bg border border-danger-border text-danger-text px-4 py-3 text-sm flex items-start gap-2.5">
                      <Icon name="danger" className="w-4 h-4 mt-0.5 shrink-0" />
                      <span>{photoError}</span>
                    </div>
                  )}
                  <div className="pt-1 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <p className="text-xs text-muted">We check lighting, fine textures, and digital editing clues.</p>
                    <button type="button" onClick={() => runPhotoCheck()} className="w-full sm:w-auto px-7 py-3 rounded-2xl bg-brand hover:bg-brand-hover active:scale-[0.99] text-white font-semibold text-sm sm:text-base shadow-sm transition cursor-pointer">Check Photo</button>
                  </div>
                </div>
              )}
            </div>
          )}

          {view === 'loading' && (
            <div className="py-12 sm:py-16 text-center space-y-5 animate-gentle-in">
              <div className="relative w-14 h-14 mx-auto flex items-center justify-center">
                <div className="absolute inset-0 rounded-full bg-blue-100 animate-calm-pulse"></div>
                <div className="relative w-10 h-10 rounded-full bg-white border border-blue-200 flex items-center justify-center text-brand shadow-subtle"><Icon name="search" className="w-5 h-5" /></div>
              </div>
              <div className="space-y-1.5"><p className="font-display text-lg font-semibold text-ink">{loadingTitle}</p><p className="text-sm text-muted">Just a moment — putting everything into plain English for you.</p></div>
              <div className="max-w-xs mx-auto h-1.5 bg-gray-100 rounded-full overflow-hidden"><div className="w-1/2 h-full bg-brand/70 rounded-full animate-gentle-progress"></div></div>
            </div>
          )}

          {view === 'result' && result && palette && (
            <div className="space-y-6 animate-gentle-in">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={resetToInput}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-semibold text-ink bg-[#FAF9F7] hover:bg-gray-100 border border-hairline shadow-subtle transition cursor-pointer"
                >
                  <Icon name="back" className="w-4 h-4 text-muted" />
                  <span>{({ message: 'Check another message', link: 'Check another link', photo: 'Check another photo' })[result.type] || 'Check something else'}</span>
                </button>
              </div>
              <div className={`rounded-2xl p-5 sm:p-6 border flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${palette.banner}`}>
                <div className="flex items-start gap-4">
                  <div className={`w-12 h-12 rounded-2xl flex items-center justify-center shrink-0 ${palette.icon}`}><Icon name={palette.iconName} className="w-6 h-6" /></div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-medium uppercase tracking-wide opacity-80">{({ message: 'Message Check', link: 'Link Check', photo: 'Photo Check' })[result.type]}</span>
                      {result.verdict && (
                        <span className="px-2 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wide bg-white/80 border border-black/10">
                          Verdict: {result.verdict}
                        </span>
                      )}
                      {result.riskLevel && (
                        <span className="px-2 py-0.5 rounded-full text-[11px] font-bold uppercase tracking-wide bg-white/80 border border-black/10">
                          Risk: {result.riskLevel}
                        </span>
                      )}
                    </div>
                    <h2 className="font-display text-xl sm:text-2xl font-bold leading-snug mt-0.5">{result.title}</h2>
                    <p className="text-sm mt-1 leading-relaxed opacity-90">{result.subtitle}</p>
                  </div>
                </div>
                <div className="sm:w-44 shrink-0 bg-white/80 rounded-xl p-3 border border-black/5">
                  <div className="flex items-center justify-between text-xs font-semibold mb-1.5"><span className="text-muted">Confidence</span><span className="text-ink">{result.confidence}% confident</span></div>
                  <div className="w-full h-2 bg-gray-200/80 rounded-full overflow-hidden"><div className={`h-full rounded-full transition-all duration-700 ${palette.bar}`} style={{ width: `${result.confidence}%` }} /></div>
                </div>
              </div>
              <div className="space-y-4">{result.type === 'message' ? renderMessageSpecific() : result.type === 'link' ? renderLinkSpecific() : renderPhotoSpecific()}</div>
              <div className="rounded-2xl bg-[#FAF9F7] border border-hairline p-5 space-y-3">
                <h3 className="font-display text-sm font-bold text-ink">Why we think this</h3>
                <ul className="space-y-2.5 text-sm text-ink/90 leading-relaxed">{result.reasons.map((reason) => <li key={reason} className="flex items-start gap-2.5"><span className="w-1.5 h-1.5 rounded-full bg-brand mt-2 shrink-0"></span><span>{reason}</span></li>)}</ul>
              </div>
              <div className={`rounded-2xl p-5 border flex items-start gap-3.5 ${palette.advice}`}>
                <Icon name="info" className="w-5 h-5 mt-0.5 shrink-0" /><div><h3 className="font-display text-sm font-bold text-ink">What you should do</h3><p className="text-sm text-ink/85 mt-1 leading-relaxed">{result.advice}</p></div>
              </div>
              <div className="pt-2 flex justify-center sm:justify-start"><button type="button" onClick={resetToInput} className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold text-ink bg-[#FAF9F7] hover:bg-gray-100 border border-hairline transition cursor-pointer"><Icon name="back" className="w-4 h-4 text-muted" /><span>Check something else</span></button></div>
            </div>
          )}
        </section>

        <section className="max-w-[780px] mx-auto mt-10">
          <div className="flex items-center justify-between mb-3 px-1">
            <h2 className="font-display text-sm font-semibold text-muted uppercase tracking-wider">Recent Checks</h2>
            {recentChecks.length > 0 && <button type="button" onClick={() => { setRecentChecks([]); showToast('Recent checks cleared.') }} className="text-xs font-medium text-muted hover:text-ink transition cursor-pointer">Clear</button>}
          </div>
          <div className="bg-white rounded-2xl border border-hairline shadow-subtle divide-y divide-hairline overflow-hidden">
            {recentChecks.length === 0 ? <div className="p-6 text-center text-sm text-muted">Your recent checks from this visit will appear right here.</div> : recentChecks.map((item) => (
              <button key={item.id} type="button" onClick={() => restoreRecent(item)} className="w-full text-left px-4 sm:px-5 py-3.5 hover:bg-[#FAF9F7] transition flex items-center justify-between gap-3 cursor-pointer">
                <div className="flex items-center gap-3 min-w-0"><div className="w-8 h-8 rounded-xl bg-[#FAF9F7] border border-hairline flex items-center justify-center shrink-0"><Icon name={item.type} className="w-4 h-4 text-muted" /></div><span className="text-sm text-ink truncate">{item.snippet}</span></div>
                <span className={`px-2.5 py-1 rounded-full text-xs font-semibold border shrink-0 ${item.result.status === 'safe' ? 'bg-safe-bg text-safe-text border-safe-border' : item.result.status === 'caution' ? 'bg-caution-bg text-caution-text border-caution-border' : 'bg-danger-bg text-danger-text border-danger-border'}`}>{item.result.title}</span>
              </button>
            ))}
          </div>
        </section>

        <section id="how-it-works" className="max-w-[780px] mx-auto mt-16 sm:mt-20 pt-10 border-t border-hairline">
          <div className="text-center mb-8"><h2 className="font-display text-xl sm:text-2xl font-bold text-ink">How ClearCheck works</h2><p className="text-sm text-muted mt-1.5">Simple, calm protection in three quick steps.</p></div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-6 sm:gap-8">
            {[
              ['1. Share what you got', "Paste a text, drop in a link, or pick a photo you're unsure about. No sign-up required.", 'message'],
              ['2. Smart AI review', 'Our AI gently looks for common scam tricks, fake lookalike websites, and AI photo clues.', 'search'],
              ['3. Clear, calm advice', 'Get a straightforward answer in everyday language, plus helpful tips on what to do next.', 'check'],
            ].map(([title, copy, icon]) => (
              <div key={title} className="text-center sm:text-left space-y-2.5"><div className="w-10 h-10 mx-auto sm:mx-0 rounded-xl bg-white border border-hairline shadow-subtle flex items-center justify-center text-brand"><Icon name={icon} className="w-5 h-5" /></div><h3 className="font-display text-base font-semibold text-ink">{title}</h3><p className="text-sm text-muted leading-relaxed">{copy}</p></div>
            ))}
          </div>
        </section>
      </main>

      <footer className="border-t border-hairline bg-white/60 py-7">
        <div className="max-w-4xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-muted"><p><span className="font-semibold text-ink">ClearCheck</span> — Designed for everyday digital safety.</p><p>Always verify urgent financial requests using official phone numbers.</p></div>
      </footer>

      {privacyOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-gray-900/35 backdrop-blur-[2px]" onClick={(event) => event.target === event.currentTarget && setPrivacyOpen(false)}>
          <div className="bg-white rounded-3xl max-w-md w-full p-6 sm:p-7 border border-hairline shadow-soft space-y-4 animate-gentle-in">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3"><div className="w-10 h-10 rounded-xl bg-safe-bg border border-safe-border flex items-center justify-center text-safe-text"><Icon name="lock" className="w-5 h-5" /></div><div><h3 className="font-display text-lg font-bold text-ink">Your privacy comes first</h3><p className="text-xs text-muted">Simple, private, and stress-free</p></div></div>
              <button type="button" onClick={() => setPrivacyOpen(false)} className="p-1.5 rounded-xl text-muted hover:text-ink hover:bg-gray-100 transition cursor-pointer" aria-label="Close"><Icon name="close" className="w-5 h-5" /></button>
            </div>
            <div className="space-y-3 text-sm text-muted leading-relaxed">
              <p>Checking a suspicious text, link, or photo shouldn't feel risky. Everything you test in ClearCheck stays private to your session.</p>
              <ul className="space-y-2 text-ink/90">{['No account, phone number, or email is needed to use ClearCheck.','Links are inspected safely without opening them on your phone or computer.','Your recent checks list stays only in this browser tab and clears whenever you want.'].map((copy) => <li key={copy} className="flex items-start gap-2.5"><span className="text-safe-text font-bold mt-0.5">&#10003;</span><span>{copy}</span></li>)}</ul>
            </div>
            <div className="pt-2"><button type="button" onClick={() => setPrivacyOpen(false)} className="w-full py-2.5 rounded-xl bg-brand hover:bg-brand-hover text-white font-semibold text-sm transition cursor-pointer">Sounds good</button></div>
          </div>
        </div>
      )}
    </div>
  )
}

export default App
