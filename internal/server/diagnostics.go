package server

import (
	"fmt"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
	"sing-box-control/internal/subscription"
)

type publicEndpointView struct {
	subscription.Endpoint
	ProbeLabel string
	ProbeAt    time.Time
}

type userNodeAccess struct {
	ID, Name, State string
}

const authorizationAlertFailures = 3

func (s *Server) nodeDiagnostics(n Node, now time.Time) nodeView {
	view := nodeView{Node: n, Online: s.nodeOnline(n, now)}
	view.VersionLabel, view.VersionMismatch = nodeVersion(n.Status)
	switch {
	case n.Archived:
		view.AgentState = "已归档"
	case n.Revoked:
		view.AgentState = "凭证已撤销"
	case n.Heartbeat.IsZero():
		view.AgentState = "等待注册"
	case s.agentOnline(n, now):
		view.AgentState = "心跳正常"
	default:
		view.AgentState = "心跳超时"
	}
	switch {
	case !s.agentOnline(n, now):
		view.CoreState, view.AuthorizationState = "待确认", "待确认"
	case n.CoreStopped && n.GroupBlocked && !n.StopRequested:
		view.CoreState, view.AuthorizationState = "组流量超限已停", "代理已停"
	case n.CoreStopped:
		view.CoreState, view.AuthorizationState = "已关机", "代理已停"
	case n.GroupBlocked && !n.StopRequested:
		view.CoreState, view.AuthorizationState = "组流量超限待关机", "等待撤销"
	case n.stopWanted():
		view.CoreState, view.AuthorizationState = "关机待确认", "等待撤销"
	case n.CoreRunning && n.authorizationResyncing():
		view.CoreState, view.AuthorizationState = "运行中", "授权重同步中"
	case n.CoreRunning:
		view.CoreState, view.AuthorizationState = "运行中", "待同步"
		if n.Applied > 0 && n.Applied == n.DesiredRevision {
			view.AuthorizationState = "已同步"
		}
	default:
		view.CoreState, view.AuthorizationState = "未运行或不可达", "待确认"
	}
	if s.agentOnline(n, now) && !n.stopWanted() && !n.CoreStopped && n.DesiredRevision != 0 &&
		n.Authorization.FailedRevision == n.DesiredRevision && n.Authorization.ConsecutiveFailures >= authorizationAlertFailures {
		view.AuthorizationAlert = true
		view.AuthorizationState = "授权持续应用失败"
		view.AuthorizationFailure = authorizationFailureLabel(n.Authorization.FailureReason)
	}
	if n.Status.Pending > 0 && !n.Status.OldestUnsent.IsZero() {
		view.BacklogAge = max(0, now.Sub(n.Status.OldestUnsent)).Truncate(time.Second).String()
	}
	return view
}

// nodeVersion compares the last reported versions with this Control. Core reports none while stopped.
func nodeVersion(status protocol.Status) (label string, mismatch bool) {
	agent, coreVersion := status.Version, status.CoreVersion
	mismatch = (agent != "" && agent != core.Version) || (coreVersion != "" && coreVersion != core.Version)
	switch {
	case agent == "" && coreVersion == "":
		return "—", false
	case coreVersion == "":
		return "Agent " + agent, mismatch
	case agent == coreVersion:
		return agent, mismatch
	default:
		return "Agent " + agent + " · Core " + coreVersion, mismatch
	}
}

func authorizationFailureLabel(reason protocol.AuthorizationFailure) string {
	switch reason {
	case protocol.AuthorizationRevisionConflict:
		return "Core 授权版本冲突"
	case protocol.AuthorizationDigestMismatch:
		return "授权摘要不匹配"
	case protocol.AuthorizationTooManyUsers:
		return "授权用户数超过 Core 上限"
	case protocol.AuthorizationInvalidUser:
		return "授权用户无效或重复"
	case protocol.AuthorizationInvalidCredential:
		return "协议凭据无效或重复"
	case protocol.AuthorizationDuplicateCredential:
		return "协议凭据重复"
	case protocol.AuthorizationInvalidSnapshot:
		return "授权快照无效"
	case protocol.AuthorizationCoreUnavailable:
		return "Core 管理接口不可达"
	default:
		return "请查看 Agent 日志"
	}
}

func populateProbeView(view *nodeView, enabled bool, targets map[string]subscription.Endpoint, snapshot probeSnapshot, now time.Time) {
	expected, ok, failed := 0, 0, 0
	for _, e := range view.Endpoints {
		row := publicEndpointView{Endpoint: e, ProbeLabel: "待拨测"}
		if !e.Published || view.Drained || view.Archived || view.Revoked || view.stopWanted() {
			row.ProbeLabel = "未参与拨测"
		} else if !enabled {
			row.ProbeLabel = "未配置"
		} else {
			expected++
			key := probeEndpointKey(view.ID, e)
			if _, eligible := targets[key]; !eligible {
				row.ProbeLabel = "拨测账号授权未就绪"
			} else if result, found := snapshot.Results[key]; found {
				row.ProbeAt = snapshot.At
				if now.Sub(snapshot.At) > probeFreshness {
					row.ProbeLabel = "结果已过期"
				} else {
					row.ProbeLabel = probeLabel(result)
					if result.Status == protocol.ProbeOK {
						ok++
					} else {
						failed++
					}
				}
			}
		}
		view.PublicEndpoints = append(view.PublicEndpoints, row)
	}
	switch {
	case !enabled:
		view.ProbeSummary = "未配置"
	case expected == 0:
		view.ProbeSummary = "无待测入口"
	default:
		view.ProbeSummary = fmt.Sprintf("通过 %d / %d", ok, expected)
		if failed > 0 {
			view.ProbeSummary += fmt.Sprintf(" · 失败 %d", failed)
		}
		if waiting := expected - ok - failed; waiting > 0 {
			view.ProbeSummary += fmt.Sprintf(" · 待验证 %d", waiting)
		}
	}
}

func probeLabel(result protocol.ProbeResult) string {
	switch result.Status {
	case protocol.ProbeOK:
		return fmt.Sprintf("通过 · %d ms", result.LatencyMS)
	case protocol.ProbeClient:
		return "拨测客户端未启动"
	case protocol.ProbeResponse:
		return "HTTPS 响应异常"
	default:
		return "代理连通失败"
	}
}

func (s *Server) userNodeAccess(n Node, authorized bool, now time.Time) string {
	switch {
	case n.Revoked:
		return "节点凭证已撤销"
	case !s.agentOnline(n, now):
		return "Agent 心跳不可用，授权待确认"
	case n.GroupBlocked && !n.StopRequested:
		return "所在服务器组流量超限，代理已停止"
	case n.CoreStopped || n.stopWanted():
		return "节点已关机或正在关机"
	case !n.CoreRunning:
		return "Core 未运行或不可达"
	case n.Applied == 0 || n.Applied != n.DesiredRevision || n.authorizationResyncing():
		return "等待节点应用最新授权"
	case !authorized:
		return "当前用户不具备接入条件"
	default:
		return "授权已同步"
	}
}
