/* Native-dependent code for OpenBSD.

   Copyright (C) 2012-2026 Free Software Foundation, Inc.

   This file is part of GDB.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.  */

#include "breakpoint.h"
#include "gdbthread.h"
#include "inferior.h"
#include "target.h"

#include <sys/types.h>
#include <sys/ptrace.h>
#include <sys/sysctl.h>
#include <limits.h>
#include <signal.h>
#include "gdbsupport/gdb_wait.h"

#include "inf-ptrace.h"
#include "obsd-nat.h"
#include "gdbsupport/eintr.h"

/* OpenBSD 5.2 and later include rthreads which uses a thread model
   that maps userland threads directly onto kernel threads in a 1:1
   fashion.  */

std::string
obsd_nat_target::pid_to_str (ptid_t ptid)
{
  if (ptid.lwp () != 0)
    return string_printf ("thread %ld of process %d", ptid.lwp (), ptid.pid ());

  return normal_pid_to_str (ptid);
}

void
obsd_nat_target::update_thread_list ()
{
  pid_t pid = inferior_ptid.pid ();
  struct ptrace_thread_state pts;

  prune_threads (this);

  if (ptrace (PT_GET_THREAD_FIRST, pid, (caddr_t)&pts, sizeof pts) == -1)
    perror_with_name (("ptrace"));

  while (pts.pts_tid != -1)
    {
      ptid_t ptid = ptid_t (pid, pts.pts_tid, 0);

      if (!in_thread_list (this, ptid))
	{
	  if (inferior_ptid.lwp () == 0)
	    thread_change_ptid (this, inferior_ptid, ptid);
	  else
	    add_thread (this, ptid);
	}

      if (ptrace (PT_GET_THREAD_NEXT, pid, (caddr_t)&pts, sizeof pts) == -1)
	perror_with_name (("ptrace"));
    }
}

#ifdef HAVE_GETEXECPATH
/* The auxv entry in which OpenBSD 8.0 and later pass the address of
   the realpath of the executable, which getexecpath(3) returns.  This
   is AUX_openbsd_execpath, but <sys/exec_elf.h> only defines it for the
   kernel and ld.so.  */

#define OBSD_AUX_EXECPATH 4001

/* Implement the "pid_to_exec_file" target_ops method.  */

const char *
obsd_nat_target::pid_to_exec_file (int pid)
{
  /* An auxv entry, which is AuxInfo in <sys/exec_elf.h>.  */
  struct
  {
    int32_t au_id;
    unsigned long au_v;
  } auxv[64];
  struct ptrace_io_desc piod;

  piod.piod_op = PIOD_READ_AUXV;
  piod.piod_offs = 0;
  piod.piod_addr = auxv;
  piod.piod_len = sizeof auxv;
  if (ptrace (PT_IO, pid, (caddr_t) &piod, 0) == -1)
    return nullptr;

  unsigned long execpath = 0;
  for (size_t i = 0; i < piod.piod_len / sizeof auxv[0]; i++)
    {
      if (auxv[i].au_id == 0)
	break;
      if (auxv[i].au_id == OBSD_AUX_EXECPATH)
	{
	  execpath = auxv[i].au_v;
	  break;
	}
    }

  /* The kernel could not tell the path.  */
  if (execpath == 0)
    return nullptr;

  static char buf[PATH_MAX];

  piod.piod_op = PIOD_READ_D;
  piod.piod_offs = (void *) execpath;
  piod.piod_addr = buf;
  piod.piod_len = sizeof buf;
  if (ptrace (PT_IO, pid, (caddr_t) &piod, 0) == -1
      || memchr (buf, '\0', piod.piod_len) == nullptr)
    return nullptr;

  return buf;
}
#endif

#if defined (PT_GET_SIGINFO) && defined (TRAP_EXEC)
/* Return process PID's argv[0], or an empty string if it cannot be
   read.  */

static std::string
obsd_proc_argv0 (pid_t pid)
{
  int mib[4] = { CTL_KERN, KERN_PROC_ARGS, pid, KERN_PROC_ARGV };
  size_t len;

  if (sysctl (mib, 4, nullptr, &len, nullptr, 0) == -1)
    return {};

  gdb::unique_xmalloc_ptr<char *> argv ((char **) xmalloc (len));
  if (sysctl (mib, 4, argv.get (), &len, nullptr, 0) == -1
      || argv.get ()[0] == nullptr)
    return {};

  return argv.get ()[0];
}
#endif

/* Enable additional event reporting on a new or existing process.  */

static void
obsd_enable_proc_events (pid_t pid)
{
  ptrace_event_t pe;

  /* Set the initial event mask.  */
  memset (&pe, 0, sizeof pe);
  pe.pe_set_event |= PTRACE_FORK;
#if defined (PTRACE_VFORK) && defined (PTRACE_VFORK_DONE)
  pe.pe_set_event |= PTRACE_VFORK | PTRACE_VFORK_DONE;
#endif
  if (ptrace (PT_SET_EVENT_MASK, pid,
	      (PTRACE_TYPE_ARG3)&pe, sizeof pe) == -1)
    perror_with_name (("ptrace"));
}

ptid_t
obsd_nat_target::wait (ptid_t ptid, struct target_waitstatus *ourstatus,
		       target_wait_flags options)
{
  ptid_t wptid = inf_ptrace_target::wait (ptid, ourstatus, options);
  if (ourstatus->kind () == TARGET_WAITKIND_STOPPED)
    {
      ptrace_state_t pe;

      pid_t pid = wptid.pid ();
      if (ptrace (PT_GET_PROCESS_STATE, pid, (caddr_t)&pe, sizeof pe) == -1)
	perror_with_name (("ptrace"));

      wptid = ptid_t (pid, pe.pe_tid, 0);

      switch (pe.pe_report_event)
	{
	case PTRACE_FORK:
#if defined (PTRACE_VFORK) && defined (PTRACE_VFORK_DONE)
	case PTRACE_VFORK:
#endif
	  {
	    int event = pe.pe_report_event;
	    ptid_t child_ptid (pe.pe_other_pid);

	    /* Make sure the other end of the fork is stopped too.  */
	    pid_t fpid = gdb::waitpid (pe.pe_other_pid, nullptr, 0);
	    if (fpid == -1)
	      perror_with_name (("waitpid"));

	    if (ptrace (PT_GET_PROCESS_STATE, fpid,
			(caddr_t)&pe, sizeof pe) == -1)
	      perror_with_name (("ptrace"));

	    gdb_assert (pe.pe_report_event == event);
	    gdb_assert (pe.pe_other_pid == pid);
	    if (find_inferior_pid (this, fpid) != nullptr)
	      {
		child_ptid = ptid_t (pe.pe_other_pid);
		wptid = ptid_t (fpid, pe.pe_tid, 0);
	      }

	    obsd_enable_proc_events (child_ptid.pid ());

	    if (event == PTRACE_FORK)
	      ourstatus->set_forked (child_ptid);
#if defined (PTRACE_VFORK) && defined (PTRACE_VFORK_DONE)
	    else
	      {
		/* Unlike on other systems, the child of a vfork gets a
		   copy of its parent's memory, but infrun expects it to
		   share the memory and only removes the breakpoints from
		   the parent.  The child does not stop for the debugger
		   again before it calls execve(2) or exits, so a
		   breakpoint left in its copy would kill it.  Remove them
		   now, as infrun does for fork.  */
		inferior *parent_inf = find_inferior_pid (this, wptid.pid ());
		gdb_assert (parent_inf != nullptr);

		scoped_restore_current_thread restore_thread;
		switch_to_inferior_no_thread (parent_inf);
		detach_breakpoints (child_ptid);

		ourstatus->set_vforked (child_ptid);
	      }
#endif
	  }
	  break;

#if defined (PTRACE_VFORK) && defined (PTRACE_VFORK_DONE)
	case PTRACE_VFORK_DONE:
	  /* The child of a vfork has called execve(2) or exited.  */
	  ourstatus->set_vfork_done ();
	  break;
#endif
	}

#if defined (PT_GET_SIGINFO) && defined (TRAP_EXEC)
      /* The stop after a successful execve(2) is marked with
	 TRAP_EXEC.  A kernel without PT_GET_SIGINFO fails the request,
	 so then the stop is reported as a plain SIGTRAP as before.  */
      ptrace_siginfo_t psi;

      if (pe.pe_report_event == 0
	  && ourstatus->sig () == GDB_SIGNAL_TRAP
	  && ptrace (PT_GET_SIGINFO, pid, (caddr_t) &psi, sizeof psi) == 0
	  && psi.psi_siginfo.si_code == TRAP_EXEC)
	{
	  const char *exec_file = pid_to_exec_file (pid);

	  /* The kernel cannot always tell the path, e.g. if the
	     directory was removed, so then fall back to argv[0].  */
	  if (exec_file != nullptr)
	    ourstatus->set_execd (make_unique_xstrdup (exec_file));
	  else
	    ourstatus->set_execd
	      (make_unique_xstrdup (obsd_proc_argv0 (pid).c_str ()));
	}
#endif

      /* Ensure the ptid is updated with an LWP id on the first stop
	 of a process.  */
      if (!in_thread_list (this, wptid))
	{
	  if (in_thread_list (this, ptid_t (pid)))
	    thread_change_ptid (this, ptid_t (pid), wptid);
	  else
	    add_thread (this, wptid);
	}
    }
  return wptid;
}

/* Implement the "xfer_partial" target_ops method.  */

enum target_xfer_status
obsd_nat_target::xfer_partial (enum target_object object,
			       const char *annex, gdb_byte *readbuf,
			       const gdb_byte *writebuf,
			       ULONGEST offset, ULONGEST len,
			       ULONGEST *xfered_len)
{
#ifdef PT_GET_SIGINFO
  if (object == TARGET_OBJECT_SIGNAL_INFO)
    {
      ptrace_siginfo_t psi;

      /* OpenBSD cannot change the siginfo of a stopped process.  */
      if (writebuf != nullptr)
	return TARGET_XFER_E_IO;

      if (ptrace (PT_GET_SIGINFO, inferior_ptid.pid (),
		  (caddr_t) &psi, sizeof psi) == -1)
	return TARGET_XFER_E_IO;

      /* The siginfo is that of the thread that stopped the process.  */
      if (inferior_ptid.lwp () != 0 && inferior_ptid.lwp () != psi.psi_tid)
	return TARGET_XFER_E_IO;

      if (offset >= sizeof (psi.psi_siginfo))
	return TARGET_XFER_EOF;

      if (offset + len > sizeof (psi.psi_siginfo))
	len = sizeof (psi.psi_siginfo) - offset;

      memcpy (readbuf, (gdb_byte *) &psi.psi_siginfo + offset, len);
      *xfered_len = len;
      return TARGET_XFER_OK;
    }
#endif

  return inf_ptrace_target::xfer_partial (object, annex, readbuf, writebuf,
					  offset, len, xfered_len);
}

void
obsd_nat_target::post_attach (int pid)
{
  obsd_enable_proc_events (pid);
}

/* Implement the virtual inf_ptrace_target::post_startup_inferior method.  */

void
obsd_nat_target::post_startup_inferior (ptid_t pid)
{
  obsd_enable_proc_events (pid.pid ());
}

/* Target hook for follow_fork.  */

void
obsd_nat_target::follow_fork (inferior *child_inf, ptid_t child_ptid,
			      target_waitkind fork_kind,
			      bool follow_child, bool detach_fork)
{
  inf_ptrace_target::follow_fork (child_inf, child_ptid, fork_kind,
				  follow_child, detach_fork);

  if (!follow_child && detach_fork)
    {
      /* Breakpoints have already been detached from the child, by
	 infrun.c after a fork and by wait after a vfork.  */

      if (ptrace (PT_DETACH, child_ptid.pid (), (PTRACE_TYPE_ARG3)1, 0) == -1)
	perror_with_name (("ptrace"));
    }
}

int
obsd_nat_target::insert_fork_catchpoint (int pid)
{
  return 0;
}

int
obsd_nat_target::remove_fork_catchpoint (int pid)
{
  return 0;
}

int
obsd_nat_target::insert_vfork_catchpoint (int pid)
{
#if defined (PTRACE_VFORK) && defined (PTRACE_VFORK_DONE)
  return 0;
#else
  return 1;
#endif
}

int
obsd_nat_target::remove_vfork_catchpoint (int pid)
{
#if defined (PTRACE_VFORK) && defined (PTRACE_VFORK_DONE)
  return 0;
#else
  return 1;
#endif
}

int
obsd_nat_target::insert_exec_catchpoint (int pid)
{
#if defined (PT_GET_SIGINFO) && defined (TRAP_EXEC)
  return 0;
#else
  return 1;
#endif
}

int
obsd_nat_target::remove_exec_catchpoint (int pid)
{
#if defined (PT_GET_SIGINFO) && defined (TRAP_EXEC)
  return 0;
#else
  return 1;
#endif
}
