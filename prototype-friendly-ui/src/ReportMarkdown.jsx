import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { reportDisallowedElements, reportMarkdownComponents } from "./reportMarkdownOptions.js";
import { defangReportText } from "./defangReport.js";

export default function ReportMarkdown({ children }) {
  return <ReactMarkdown remarkPlugins={[remarkGfm]} components={reportMarkdownComponents} disallowedElements={reportDisallowedElements}>{defangReportText(children)}</ReactMarkdown>;
}
