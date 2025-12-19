<div align="center">
<img width="1200" height="475" alt="GHBanner" src="https://github.com/user-attachments/assets/0aa67016-6eaf-458a-adb2-6e31a0763ed6" />
</div>

# HR Multi-Agent System

Enterprise-grade HR automation platform with intelligent resume screening and human oversight.

## 📦 Installation & Setup

### Prerequisites

- **Node.js** 16+ and npm
- **Google Gemini API Key** from [Google AI Studio](https://makersuite.google.com/app/apikey)

### Quick Start

1. **Navigate to project directory:**
```bash
cd hr-multi-agent-system
```

2. **Install dependencies:**
```bash
npm install
```

3. **Configure environment variables:**

Create `.env.local` file in project root:
```env
GEMINI_API_KEY=your_api_key_here
```

Or set using VITE prefix:
```env
VITE_GEMINI_API_KEY=your_api_key_here
```

4. **Start development server:**
```bash
npm run dev
```

5. **Access application:**
- Open browser to `http://localhost:5173`
- Default port is 5173 (Vite) or 3000 depending on configuration. It will show the port and server address.

### Production Build

```bash
npm run build
npm run preview
```

## 🚀 Usage

### Resume Screening

1. Navigate to **Talent Scout** tab
2. Upload resume files or paste text
3. Enter job description
4. Click "Screen Resumes"
5. Review automated results

### Human Review

1. Access **Human Review** tab
2. Review cases sorted by priority
3. Make final decisions on flagged items
4. Provide feedback for system improvement

### Other Features

- **Manager**: Candidate overview and workflow management
- **Onboarder**: Generate onboarding plans for new hires
- **Policy Q&A**: HR policy assistance chatbot

## � Configuration

### Memory Management

Clear memory if needed:
```bash
# Through UI or manually:
rm -rf .memory-store/
```

### Testing

Run validation tests:
```bash
node run-security-tests.js
```

## � Project Structure

```
hr-multi-agent-system/
├── components/          # React UI components
│   ├── TalentScout.tsx
│   ├── HumanReviewDashboard.tsx
│   └── ...
├── services/           # Backend services
│   ├── securityValidationService.ts
│   ├── humanReviewService.ts
│   └── ...
├── test-resumes/       # Test files
└── styles/            # CSS styling
```

FOR POLICY Q&A:
The company policy is written inside a function in geminiService.ts.
The chatbot picks all required data from here to answer any query.

## 🛡️ Security

- Multi-layer validation for all inputs
- Human review for flagged cases
- Continuous learning from feedback
- Statistics tracking for accuracy

## Available Scripts

- `npm run dev` - Start development server
- `npm run build` - Build for production
- `npm run preview` - Preview production build
- `npm test` - Run tests (if configured)

## 🆘 Troubleshooting

**API Key Issues:**
- Verify key is correctly set in `.env.local`
- Try both `GEMINI_API_KEY` and `VITE_GEMINI_API_KEY`
- Check key validity at Google AI Studio

**Build Errors:**
```bash
rm -rf node_modules package-lock.json
npm install
```

**Port Already in Use:**
```bash
# Kill process on port 5173
lsof -ti:5173 | xargs kill -9
```

**Storage Issues:**
- Clear browser localStorage/sessionStorage
- Delete `.memory-store/` directory

## 📄 License
Proprietary - Internal Use Only
Property Of:
Manik Bansal
Prathmesh Sharma
Samyak Jain
Arnav Agnihotri