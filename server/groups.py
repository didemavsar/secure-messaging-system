from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import threading


class GroupError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass
class Group:
    group_id: str
    group_name: str
    creator: str
    members: list[str] = field(default_factory=list)
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    admins: list[str] = field(default_factory=list)
    revision: int = 0

    def snapshot(self):
        return replace(self, members=self.members.copy(), admins=self.admins.copy())

    def to_dict(self) -> dict[str, object]:
        return {
            "group_id": self.group_id,
            "group_name": self.group_name,
            "admins": list(self.admins),
            "revision": self.revision,
            "creator": self.creator,
            "members": list(self.members),
            "created_at": self.created_at,
        }


class GroupManager:
    def __init__(self) -> None:
        self._groups: dict[str, Group] = {}
        self._name_index: dict[str, str] = {}
        self._counter = 0
        self._lock = threading.Lock()

    def create_group(self, group_name: str, creator_id: str) -> Group:
        clean_name = group_name.strip()
        if not clean_name:
            raise GroupError("INVALID_GROUP_NAME", "Grup adı boş olamaz.")

        key = clean_name.lower()
        with self._lock:
            if key in self._name_index:
                raise GroupError("GROUP_EXISTS", f"Bu isimde bir grup zaten var: {clean_name}")
            self._counter += 1
            group_id = f"grp_{self._counter}"
            group = Group(
                group_id=group_id,
                group_name=clean_name,
                creator=creator_id,
                admins=[creator_id],
                members=[creator_id],
            )
            self._groups[group_id] = group
            self._name_index[key] = group_id
            return group.snapshot()

    def add_member(self, group_id: str, requester_id: str, member_id: str) -> Group:
        clean_member = member_id.strip()
        if not clean_member:
            raise GroupError("INVALID_MEMBER", "Eklenecek kullanıcı adı boş olamaz.")

        with self._lock:
            group = self._groups.get(group_id)
            if group is None:
                raise GroupError("GROUP_NOT_FOUND", f"Grup bulunamadı: {group_id}")
            if requester_id not in group.members:
                raise GroupError(
                    "NOT_GROUP_MEMBER",
                    f"Bu gruba üye eklemek için grup üyesi olmalısınız: {group_id}",
                )
            if clean_member in group.members:
                raise GroupError(
                    "ALREADY_IN_GROUP",
                    f"Kullanıcı zaten grupta: {clean_member}",
                )
            group.members.append(clean_member)
            group.revision += 1
            return group.snapshot()

    def set_admin(self, group_id: str, requester_id: str, member_id: str, enabled: bool) -> Group:
        with self._lock:
            group = self._groups.get(group_id)
            if group is None:
                raise GroupError("GROUP_NOT_FOUND", "Grup bulunamadı.")
            if requester_id not in group.admins:
                raise GroupError("NOT_ADMIN", "Rolleri yalnızca yöneticiler değiştirebilir.")
            if member_id not in group.members or not isinstance(enabled, bool):
                raise GroupError("INVALID_ROLE", "Geçersiz üye veya rol.")
            if enabled and member_id not in group.admins:
                group.admins.append(member_id)
                group.revision += 1
            elif not enabled and member_id in group.admins:
                if len(group.admins) == 1:
                    raise GroupError("LAST_ADMIN", "Grupta en az bir yönetici olmalı.")
                group.admins.remove(member_id)
                group.revision += 1
            return group.snapshot()

    def require_member(self, group_id: str, member_id: str) -> Group:
        with self._lock:
            group = self._groups.get(group_id)
            if group is None:
                raise GroupError("GROUP_NOT_FOUND", f"Grup bulunamadı: {group_id}")
            if member_id not in group.members:
                raise GroupError(
                    "NOT_GROUP_MEMBER",
                    f"Kullanıcı bu grubun üyesi değil: {group_id}",
                )
            return group.snapshot()

    def other_members(self, group_id: str, sender_id: str) -> list[str]:
        group = self.require_member(group_id, sender_id)
        return [m for m in group.members if m != sender_id]

    def list_groups_for_user(self, member_id: str) -> list[dict[str, object]]:
        with self._lock:
            return [
                g.to_dict()
                for g in self._groups.values()
                if member_id in g.members
            ]
